//! The Organizer view: evidence as a structured investigation. Collections,
//! tags and linked values on the left; the items they select in the
//! middle; the selected item on the right, where its title, status,
//! highlight, tags, collections, links and notes are edited. Items marked
//! with their checkbox are compared with the Comparer; what the filters
//! select is exported as Markdown or JSON.
//!
//! "Save to Organizer…" in History, Findings, the Fuzzer and the Logger
//! opens a small form that files the flow, finding or job result.
//!
//! The daemon stores everything; this view asks and draws. Titles, URLs
//! and notes can carry target text: shown as plain text.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui::{Color32, RichText};
use serde_json::{Value, json};

use super::collaborator::{clock, fixed};
use super::{AMBER, App, BLUE, GREEN, RED, View};
use crate::client::{ApiError, Reply};

/// Items asked for at once.
const MAX_ITEMS: usize = 2000;
/// Reload at most this often while changes arrive.
const RELOAD: Duration = Duration::from_millis(500);
/// A filter change reloads after this pause in typing.
const DEBOUNCE: Duration = Duration::from_millis(400);
const ROW_H_PT: f32 = 22.0;

/// The row height at the zoom of the pane being drawn.
fn row_h() -> f32 {
    crate::panes::z(ROW_H_PT)
}

/// The daemon's statuses and highlight colours (`ORGANIZER_STATUSES`,
/// `ORGANIZER_HIGHLIGHTS`, `ORGANIZER_LINK_KINDS`).
const STATUSES: [&str; 5] = ["new", "in_progress", "done", "postponed", "ignored"];
pub(super) const HIGHLIGHTS: [&str; 9] = [
    "red", "orange", "yellow", "green", "cyan", "blue", "pink", "magenta", "gray",
];
const LINK_KINDS: [&str; 4] = ["endpoint", "identity", "finding", "vulnerability"];

type Then = Box<dyn FnOnce(&mut App)>;

/// What "Save to Organizer…" files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveTarget {
    Flow(i64),
    Finding(i64),
    Result { job: i64, seq: u64 },
}

impl SaveTarget {
    fn label(&self) -> String {
        match self {
            SaveTarget::Flow(id) => format!("flow #{id}"),
            SaveTarget::Finding(id) => format!("finding #{id}"),
            SaveTarget::Result { job, seq } => format!("job {job} result #{seq}"),
        }
    }
}

/// The "Save to Organizer" form.
struct SaveForm {
    target: SaveTarget,
    collection: String,
    tags: String,
    highlight: String,
    note: String,
    busy: bool,
    error: Option<String>,
}

/// A deletion waiting for confirmation.
#[derive(Debug, Clone)]
enum Confirm {
    Item(i64, String),
    Collection(String),
}

pub struct OrganizerUi {
    loaded: bool,
    stale: bool,
    last_load: Option<Instant>,
    list_seq: u64,
    items: Vec<Value>,
    overview: Option<Value>,
    // Filters.
    collection: Option<String>,
    tag: Option<String>,
    identity: Option<String>,
    vulnerability: Option<String>,
    endpoint: Option<String>,
    status: String,
    kind: String,
    text: String,
    changed_at: Option<Instant>,
    /// Marked items, in the order marked: the first is the baseline of a
    /// comparison.
    marked: Vec<i64>,
    selected: Option<i64>,
    detail: Option<Value>,
    /// The item whose fields the edit buffers hold.
    edits_for: Option<i64>,
    title: String,
    new_tag: String,
    new_collection: String,
    link_kind: usize,
    link_value: String,
    note: String,
    // Left panel.
    create_name: String,
    rename: Option<(String, String)>,
    confirm: Option<Confirm>,
    // Export.
    markdown: bool,
    no_exchanges: bool,
    export_credentials: bool,
    export_path: String,
    save: Option<SaveForm>,
    error: Option<String>,
}

impl Default for OrganizerUi {
    fn default() -> Self {
        OrganizerUi {
            loaded: false,
            stale: false,
            last_load: None,
            list_seq: 0,
            items: Vec::new(),
            overview: None,
            collection: None,
            tag: None,
            identity: None,
            vulnerability: None,
            endpoint: None,
            status: String::new(),
            kind: String::new(),
            text: String::new(),
            changed_at: None,
            marked: Vec::new(),
            selected: None,
            detail: None,
            edits_for: None,
            title: String::new(),
            new_tag: String::new(),
            new_collection: String::new(),
            link_kind: 0,
            link_value: String::new(),
            note: String::new(),
            create_name: String::new(),
            rename: None,
            confirm: None,
            markdown: true,
            no_exchanges: false,
            export_credentials: false,
            export_path: crate::config::default_export_path("oxytalon-organizer.md")
                .display()
                .to_string(),
            save: None,
            error: None,
        }
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

fn opt(text: &str) -> Value {
    match text.trim() {
        "" => Value::Null,
        t => t.into(),
    }
}

/// Tags from `a, b c` (commas or spaces).
fn split_tags(text: &str) -> Vec<String> {
    text.split([',', ' '])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn highlight_color(name: &str) -> Option<Color32> {
    Some(match name {
        "red" => Color32::from_rgb(220, 70, 70),
        "orange" => Color32::from_rgb(235, 140, 50),
        "yellow" => Color32::from_rgb(225, 200, 60),
        "green" => Color32::from_rgb(80, 180, 90),
        "cyan" => Color32::from_rgb(70, 190, 200),
        "blue" => Color32::from_rgb(80, 130, 230),
        "pink" => Color32::from_rgb(235, 130, 180),
        "magenta" => Color32::from_rgb(200, 80, 200),
        "gray" => Color32::from_rgb(140, 140, 140),
        _ => return None,
    })
}

fn status_color(status: &str, text: Color32) -> Color32 {
    match status {
        "new" => BLUE,
        "in_progress" => AMBER,
        "done" => GREEN,
        "postponed" | "ignored" => Color32::GRAY,
        _ => text,
    }
}

/// A small coloured square (a highlight), clickable.
pub(super) fn swatch(ui: &mut egui::Ui, color: Option<Color32>, selected: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::click());
    let p = ui.painter();
    match color {
        Some(c) => {
            p.rect_filled(rect, 3.0, c);
        }
        None => {
            p.rect_stroke(
                rect,
                3.0,
                egui::Stroke::new(1.0, Color32::GRAY),
                egui::StrokeKind::Inside,
            );
        }
    }
    if selected {
        p.rect_stroke(
            rect.expand(2.0),
            3.0,
            egui::Stroke::new(1.5, ui.visuals().strong_text_color()),
            egui::StrokeKind::Outside,
        );
    }
    resp
}

impl OrganizerUi {
    /// The OrganizerFilter (as JSON) for the filters shown.
    fn filter(&self) -> Value {
        json!({
            "collection": self.collection,
            "tag": self.tag,
            "identity": self.identity,
            "vulnerability": self.vulnerability,
            "endpoint": self.endpoint,
            "status": opt(&self.status),
            "kind": opt(&self.kind),
            "text": opt(&self.text),
            "limit": MAX_ITEMS,
        })
    }

    fn filtered(&self) -> bool {
        self.collection.is_some()
            || self.tag.is_some()
            || self.identity.is_some()
            || self.vulnerability.is_some()
            || self.endpoint.is_some()
            || !self.status.is_empty()
            || !self.kind.is_empty()
            || !self.text.trim().is_empty()
    }

    fn clear_filters(&mut self) {
        self.collection = None;
        self.tag = None;
        self.identity = None;
        self.vulnerability = None;
        self.endpoint = None;
        self.status.clear();
        self.kind.clear();
        self.text.clear();
        self.changed_at = Some(Instant::now());
    }

    fn toggle_mark(&mut self, id: i64) {
        match self.marked.iter().position(|m| *m == id) {
            Some(i) => {
                self.marked.remove(i);
            }
            None => self.marked.push(id),
        }
    }

    fn collections(&self) -> Vec<String> {
        self.overview
            .as_ref()
            .and_then(|o| o["collections"].as_array())
            .into_iter()
            .flatten()
            .map(|c| s(c, "name").to_string())
            .collect()
    }

    /// The export spec for what the filters select.
    fn export_spec(&self) -> Value {
        json!({
            "filter": self.filter(),
            "format": if self.markdown { "markdown" } else { "json" },
            "no_exchanges": self.no_exchanges,
            "include_credentials": self.export_credentials,
        })
    }
}

impl App {
    pub(super) fn organizer_reset(&mut self) {
        let old = std::mem::take(&mut self.org);
        self.org = OrganizerUi {
            markdown: old.markdown,
            no_exchanges: old.no_exchanges,
            export_path: old.export_path,
            ..OrganizerUi::default()
        };
    }

    pub(super) fn organizer_event(&mut self, kind: &oxytalon_api::pb::event::Kind) {
        if let oxytalon_api::pb::event::Kind::OrganizerChanged(_) = kind {
            self.org.stale = true;
        }
    }

    /// Open the "Save to Organizer" form for `target`.
    pub(super) fn organizer_save_form(&mut self, target: SaveTarget) {
        let o = &mut self.org;
        o.save = Some(SaveForm {
            target,
            collection: o.collection.clone().unwrap_or_default(),
            tags: String::new(),
            highlight: String::new(),
            note: String::new(),
            busy: false,
            error: None,
        });
        if o.overview.is_none() {
            self.backend.organizer_overview();
        }
    }

    fn organizer_reload(&mut self) {
        let o = &mut self.org;
        o.stale = false;
        o.changed_at = None;
        o.last_load = Some(Instant::now());
        o.list_seq += 1;
        self.backend.organizer_list(o.list_seq, o.filter());
        self.backend.organizer_overview();
        if let Some(id) = o.selected {
            self.backend.organizer_get(id);
        }
    }

    pub(super) fn organizer_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::Organizer || !self.backend.is_connected() {
            return;
        }
        if !self.org.loaded {
            self.org.loaded = true;
            self.organizer_reload();
            return;
        }
        if let Some(t) = self.org.changed_at {
            if t.elapsed() >= DEBOUNCE {
                self.organizer_reload();
            } else {
                ctx.request_repaint_after(DEBOUNCE - t.elapsed());
            }
            return;
        }
        if self.org.stale {
            match self.org.last_load.map(|t| t.elapsed()) {
                Some(e) if e < RELOAD => ctx.request_repaint_after(RELOAD - e),
                _ => self.organizer_reload(),
            }
        }
    }

    pub(super) fn organizer_reply(&mut self, r: Reply) {
        let o = &mut self.org;
        match r {
            Reply::OrgList(seq, items) if seq == o.list_seq => {
                o.error = None;
                o.items = items;
            }
            Reply::OrgOverview(v) => o.overview = Some(*v),
            Reply::OrgItem(d) => {
                let id = d["item"]["id"].as_i64();
                if id.is_some() && id == o.selected {
                    if o.edits_for != id {
                        o.edits_for = id;
                        o.title = s(&d["item"], "title").to_string();
                        o.new_tag.clear();
                        o.new_collection.clear();
                        o.link_value.clear();
                        o.note.clear();
                    }
                    o.detail = Some(*d);
                }
            }
            Reply::OrgChanged(msg) => {
                if !msg.is_empty() {
                    self.log.info(msg);
                }
                o.stale = true;
            }
            Reply::OrgSaved(v) => {
                let id = v["item"]["id"].as_i64().unwrap_or(0);
                let created = v["created"].as_bool() == Some(true);
                self.log.info(format!(
                    "{} Organizer item {id}: {}",
                    if created { "saved as" } else { "added to" },
                    s(&v["item"], "title")
                ));
                o.save = None;
                o.stale = true;
            }
            _ => {}
        }
    }

    pub(super) fn organizer_error(&mut self, op: &str, err: &ApiError) -> bool {
        if !op.starts_with("Organizer") {
            return false;
        }
        let msg = format!("[{}] {}", err.code, err.message);
        let o = &mut self.org;
        if op == "OrganizerSave"
            && let Some(f) = &mut o.save
        {
            f.busy = false;
            f.error = Some(msg);
            return true;
        }
        if op == "OrganizerCompare" {
            // Shown in the Comparer, where the user went.
            return false;
        }
        o.error = Some(msg);
        true
    }

    fn organizer_change(&mut self, id: i64, change: Value) {
        self.backend.organizer_update(id, change);
    }

    /// Show an item from another view.
    pub(super) fn open_organizer_item(&mut self, id: i64) {
        self.view = View::Organizer;
        self.org.selected = Some(id);
        self.org.detail = None;
        self.backend.organizer_get(id);
    }

    pub(super) fn organizer_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("org-nav")
            .resizable(true)
            .default_size(250.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("org-nav-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| self.organizer_nav(ui));
            });
        crate::panes::Pane::right("org-detail")
            .resizable(true)
            .default_size(520.0)
            .min_size(300.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("org-detail-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| self.organizer_detail(ui));
            });
        crate::panes::Pane::top("org-bar").show(ui, |ui| self.organizer_bar(ui));
        self.organizer_rows(ui);
    }

    /// Collections, tags and linked values.
    fn organizer_nav(&mut self, ui: &mut egui::Ui) {
        let mut act: Option<Then> = None;
        let o = &mut self.org;
        ui.strong("Collections");
        ui.horizontal(|ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut o.create_name)
                    .hint_text("new collection")
                    .desired_width(crate::panes::z(150.0)),
            );
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Create").clicked() || enter) && !o.create_name.trim().is_empty() {
                let name = std::mem::take(&mut o.create_name).trim().to_string();
                act = Some(Box::new(move |a| {
                    a.backend
                        .organizer_collection(json!({ "op": "create", "name": name }));
                }));
            }
        });
        if ui
            .selectable_label(o.collection.is_none(), "All items")
            .clicked()
        {
            o.collection = None;
            o.changed_at = Some(Instant::now());
        }
        let cols: Vec<Value> = o
            .overview
            .as_ref()
            .and_then(|v| v["collections"].as_array().cloned())
            .unwrap_or_default();
        let marked = o.marked.clone();
        for c in &cols {
            let name = s(c, "name").to_string();
            if let Some((old, new)) = &mut o.rename
                && *old == name
            {
                let mut done = None;
                ui.horizontal(|ui| {
                    let r = ui
                        .add(egui::TextEdit::singleline(new).desired_width(crate::panes::z(140.0)));
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.small_button("Rename").clicked() || enter {
                        done = Some(true);
                    }
                    if ui.small_button("Cancel").clicked() {
                        done = Some(false);
                    }
                });
                if let Some(ok) = done {
                    let (old, new) = o.rename.take().unwrap_or_default();
                    let new = new.trim().to_string();
                    if ok && !new.is_empty() && new != old {
                        if o.collection.as_deref() == Some(old.as_str()) {
                            o.collection = Some(new.clone());
                        }
                        act = Some(Box::new(move |a| {
                            a.backend.organizer_collection(
                                json!({ "op": "update", "name": old, "new_name": new }),
                            );
                        }));
                    }
                }
                continue;
            }
            let label = format!("{name}  ({})", c["items"].as_u64().unwrap_or(0));
            let r = ui.selectable_label(o.collection.as_deref() == Some(name.as_str()), label);
            let r = match c["description"].as_str() {
                Some(d) if !d.is_empty() => r.on_hover_text(d),
                _ => r,
            };
            if r.clicked() {
                o.collection = Some(name.clone());
                o.changed_at = Some(Instant::now());
            }
            r.context_menu(|ui| {
                if ui
                    .add_enabled(
                        !marked.is_empty(),
                        egui::Button::new(format!("Add the {} marked item(s)", marked.len())),
                    )
                    .clicked()
                {
                    let (n, items) = (name.clone(), marked.clone());
                    act = Some(Box::new(move |a| {
                        a.backend.organizer_collection(
                            json!({ "op": "add", "name": n, "items": items }),
                        );
                    }));
                    ui.close();
                }
                if ui.button("Rename…").clicked() {
                    o.rename = Some((name.clone(), name.clone()));
                    ui.close();
                }
                if ui
                    .button(RichText::new("Delete collection…").color(RED))
                    .on_hover_text("Its items stay")
                    .clicked()
                {
                    o.confirm = Some(Confirm::Collection(name.clone()));
                    ui.close();
                }
            });
        }
        if cols.is_empty() {
            ui.label(RichText::new("No collections yet.").weak());
        }
        ui.add_space(crate::panes::z(6.0));
        let groups: [(&str, &str, &str); 4] = [
            ("Tags", "tags", "tag"),
            ("Identities", "identities", "identity"),
            ("Vulnerabilities", "vulnerabilities", "vulnerability"),
            ("Endpoints", "endpoints", "endpoint"),
        ];
        for (title, key, field) in groups {
            let values: Vec<Value> = o
                .overview
                .as_ref()
                .and_then(|v| v[key].as_array().cloned())
                .unwrap_or_default();
            egui::CollapsingHeader::new(format!("{title} ({})", values.len()))
                .id_salt(("org-group", key))
                .default_open(key != "endpoints")
                .show(ui, |ui| {
                    if values.is_empty() {
                        ui.label(RichText::new("none").weak());
                    }
                    for v in &values {
                        let value = s(v, "value").to_string();
                        let slot = match field {
                            "tag" => &mut o.tag,
                            "identity" => &mut o.identity,
                            "vulnerability" => &mut o.vulnerability,
                            _ => &mut o.endpoint,
                        };
                        let on = slot.as_deref() == Some(value.as_str());
                        let r = ui.add(
                            egui::Button::selectable(
                                on,
                                format!("{value}  ({})", v["items"].as_u64().unwrap_or(0)),
                            )
                            .truncate(),
                        );
                        if r.clicked() {
                            *slot = if on { None } else { Some(value) };
                            o.changed_at = Some(Instant::now());
                        }
                    }
                });
        }
        if let Some(a) = act {
            a(self);
        }
    }

    /// Filters, compare and export.
    fn organizer_bar(&mut self, ui: &mut egui::Ui) {
        let mut act: Option<Then> = None;
        let o = &mut self.org;
        let mut changed = false;
        ui.add_space(crate::panes::z(2.0));
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("org-status")
                .selected_text(if o.status.is_empty() {
                    "any status".to_string()
                } else {
                    o.status.replace('_', " ")
                })
                .show_ui(ui, |ui| {
                    changed |= ui
                        .selectable_value(&mut o.status, String::new(), "any status")
                        .changed();
                    for st in STATUSES {
                        changed |= ui
                            .selectable_value(&mut o.status, st.to_string(), st.replace('_', " "))
                            .changed();
                    }
                });
            egui::ComboBox::from_id_salt("org-kind")
                .selected_text(if o.kind.is_empty() {
                    "any kind"
                } else {
                    o.kind.as_str()
                })
                .show_ui(ui, |ui| {
                    for (k, label) in [
                        ("", "any kind"),
                        ("flow", "flows"),
                        ("finding", "findings"),
                        ("result", "job results"),
                    ] {
                        changed |= ui
                            .selectable_value(&mut o.kind, k.to_string(), label)
                            .changed();
                    }
                });
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut o.text)
                        .hint_text("search titles, URLs and notes")
                        .desired_width(crate::panes::z(220.0)),
                )
                .changed();
            for (label, slot) in [
                ("collection", &mut o.collection),
                ("tag", &mut o.tag),
                ("identity", &mut o.identity),
                ("vulnerability", &mut o.vulnerability),
                ("endpoint", &mut o.endpoint),
            ] {
                if let Some(v) = slot.clone()
                    && ui
                        .button(format!("{label}: {} ✕", clip(&v, 40)))
                        .on_hover_text("Remove this filter")
                        .clicked()
                {
                    *slot = None;
                    changed = true;
                }
            }
            if ui
                .add_enabled(o.filtered(), egui::Button::new("Clear filters"))
                .clicked()
            {
                o.clear_filters();
            }
        });
        ui.horizontal_wrapped(|ui| {
            let n = o.marked.len();
            if ui
                .add_enabled(n >= 2, egui::Button::new(format!("Compare marked ({n})")))
                .on_hover_text(
                    "The Comparer on the marked items' responses: the first marked is the baseline",
                )
                .on_disabled_hover_text("Mark two or more items with their checkbox")
                .clicked()
            {
                let items = o.marked.clone();
                act = Some(Box::new(move |a| {
                    a.compare_pending();
                    a.backend.organizer_compare(items);
                }));
            }
            if ui
                .add_enabled(n > 0, egui::Button::new("Clear marks"))
                .clicked()
            {
                o.marked.clear();
            }
            ui.separator();
            ui.label("Export");
            let before = o.markdown;
            egui::ComboBox::from_id_salt("org-format")
                .selected_text(if o.markdown { "Markdown" } else { "JSON" })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut o.markdown, true, "Markdown");
                    ui.selectable_value(&mut o.markdown, false, "JSON");
                });
            if before != o.markdown {
                let (from, to) = if o.markdown {
                    (".json", ".md")
                } else {
                    (".md", ".json")
                };
                if let Some(stem) = o.export_path.strip_suffix(from) {
                    o.export_path = format!("{stem}{to}");
                }
            }
            ui.checkbox(&mut o.no_exchanges, "without requests and responses")
                .on_hover_text("Metadata, links and notes only");
            super::hidden::switch(ui, &mut o.export_credentials);
            ui.add(
                egui::TextEdit::singleline(&mut o.export_path)
                    .desired_width(crate::panes::z(260.0)),
            );
            if ui
                .add_enabled(
                    !o.export_path.trim().is_empty(),
                    egui::Button::new("Export"),
                )
                .on_hover_text(
                    "Write what the filters select (the collection, or all items) to this file",
                )
                .clicked()
            {
                let (spec, path) = (o.export_spec(), PathBuf::from(o.export_path.trim()));
                o.export_credentials = false;
                act = Some(Box::new(move |a| a.backend.organizer_export(spec, path)));
            }
        });
        if changed {
            o.changed_at = Some(Instant::now());
        }
        if let Some(e) = &o.error {
            ui.label(RichText::new(e).color(RED));
        }
        ui.add_space(crate::panes::z(2.0));
        if let Some(a) = act {
            a(self);
        }
    }

    fn organizer_rows(&mut self, ui: &mut egui::Ui) {
        let o = &mut self.org;
        ui.horizontal(|ui| {
            ui.strong(o.collection.clone().unwrap_or_else(|| "All items".into()));
            ui.label(
                RichText::new(format!("{} item(s), last changed first", o.items.len())).weak(),
            );
        });
        if o.items.is_empty() {
            ui.label(
                RichText::new(if o.filtered() {
                    "No item matches these filters."
                } else {
                    "Nothing saved yet. Right-click a flow in History and choose Save to \
                     Organizer…, or use Save to Organizer… in Findings, the Fuzzer or the Logger."
                })
                .weak(),
            );
            return;
        }
        let text = ui.visuals().text_color();
        let weak = ui.visuals().weak_text_color();
        let keys = crate::nav::ListNav::begin(
            ui,
            o.items.iter().map(|it| it["id"].as_i64().unwrap_or(0)),
            o.selected,
        );
        let mut pick = keys.pick;
        let mut mark = None;
        let rows_keep = crate::panes::rows(ui, "items", row_h());
        let mut area = rows_keep.area(
            egui::ScrollArea::vertical()
                .id_salt("org-rows")
                .auto_shrink(false),
        );
        if let Some(y) = keys.index.and_then(|i| {
            let total = row_h() + ui.spacing().item_spacing.y;
            crate::nav::reveal(rows_keep.offset, ui.available_height(), i, total)
        }) {
            area = area.vertical_scroll_offset(y);
        }
        let rows_out = area.show_rows(ui, row_h(), o.items.len(), |ui, range| {
            for it in &o.items[range] {
                let id = it["id"].as_i64().unwrap_or(0);
                let sel = o.selected == Some(id);
                ui.horizontal(|ui| {
                    ui.set_height(row_h());
                    let mut on = o.marked.contains(&id);
                    let tip = match o.marked.first() {
                        Some(b) if *b == id => "Marked: the baseline of a comparison",
                        _ => "Mark for comparison or to add to a collection",
                    };
                    if ui.checkbox(&mut on, "").on_hover_text(tip).changed() {
                        mark = Some(id);
                    }
                    match it["highlight"].as_str().and_then(highlight_color) {
                        Some(c) => {
                            swatch(ui, Some(c), false).on_hover_text(s(it, "highlight"));
                        }
                        None => {
                            ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                        }
                    }
                    fixed(ui, 44.0, RichText::new(format!("#{id}")).color(weak));
                    fixed(ui, 50.0, RichText::new(s(it, "kind")).color(weak));
                    let st = s(it, "status");
                    fixed(
                        ui,
                        80.0,
                        RichText::new(st.replace('_', " ")).color(status_color(st, text)),
                    );
                    let notes = it["notes"].as_u64().unwrap_or(0);
                    fixed(
                        ui,
                        60.0,
                        RichText::new(if notes > 0 {
                            format!("✎ {notes}")
                        } else {
                            String::new()
                        })
                        .color(weak),
                    );
                    fixed(
                        ui,
                        90.0,
                        RichText::new(clock(it["updated_ms"].as_i64().unwrap_or(0))).color(weak),
                    );
                    let tags = strs(&it["tags"]).join(" ");
                    let title = if tags.is_empty() {
                        s(it, "title").to_string()
                    } else {
                        format!("{}   [{tags}]", s(it, "title"))
                    };
                    let r = ui.add(
                        egui::Button::selectable(sel, RichText::new(title).monospace()).truncate(),
                    );
                    if r.clicked() {
                        pick = Some(id);
                    }
                });
            }
        });
        rows_keep.shown(ui, rows_out.state.clamped_offset().y);
        if let Some(id) = mark {
            o.toggle_mark(id);
        }
        if let Some(id) = pick {
            o.selected = Some(id);
            o.detail = None;
            self.backend.organizer_get(id);
        }
    }

    fn organizer_detail(&mut self, ui: &mut egui::Ui) {
        let Some(id) = self.org.selected else {
            ui.add_space(crate::panes::z(8.0));
            ui.label(
                RichText::new(
                    "Select an item to edit its title, status, highlight, tags, collections, \
                     links and notes.",
                )
                .weak(),
            );
            return;
        };
        let Some(d) = self.org.detail.clone() else {
            ui.spinner();
            return;
        };
        let it = &d["item"];
        let text = ui.visuals().text_color();
        let mut act: Option<Then> = None;
        let collections = self.org.collections();
        let o = &mut self.org;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("#{id}")).strong());
            ui.label(RichText::new(s(it, "kind")).weak());
            ui.label(
                RichText::new(format!(
                    "saved by {} at {}, changed {}",
                    s(it, "created_by"),
                    clock(it["created_ms"].as_i64().unwrap_or(0)),
                    clock(it["updated_ms"].as_i64().unwrap_or(0))
                ))
                .weak(),
            );
        });
        // Title.
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut o.title)
                    .desired_width(ui.available_width() - 70.0)
                    .font(egui::TextStyle::Monospace),
            );
            let changed = o.title.trim() != s(it, "title") && !o.title.trim().is_empty();
            if ui
                .add_enabled(changed, egui::Button::new("Save"))
                .on_hover_text("Save the title")
                .clicked()
            {
                let t = o.title.trim().to_string();
                act = Some(Box::new(move |a| {
                    a.organizer_change(id, json!({ "title": t }));
                }));
            }
        });
        // Status and highlight.
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("status").weak());
            let cur = s(it, "status");
            for st in STATUSES {
                if ui
                    .selectable_label(
                        cur == st,
                        RichText::new(st.replace('_', " ")).color(status_color(st, text)),
                    )
                    .clicked()
                    && cur != st
                {
                    act = Some(Box::new(move |a| {
                        a.organizer_change(id, json!({ "status": st }));
                    }));
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("highlight").weak());
            let cur = it["highlight"].as_str();
            if swatch(ui, None, cur.is_none())
                .on_hover_text("none")
                .clicked()
            {
                act = Some(Box::new(move |a| {
                    a.organizer_change(id, json!({ "highlight": "none" }));
                }));
            }
            for h in HIGHLIGHTS {
                if swatch(ui, highlight_color(h), cur == Some(h))
                    .on_hover_text(h)
                    .clicked()
                {
                    act = Some(Box::new(move |a| {
                        a.organizer_change(id, json!({ "highlight": h }));
                    }));
                }
            }
        });
        ui.separator();
        // What it saved.
        let flow = it["flow_id"].as_i64();
        let finding = it["finding_id"].as_i64();
        ui.horizontal_wrapped(|ui| {
            let mut what = Vec::new();
            if let Some(m) = it["method"].as_str() {
                what.push(m.to_string());
            }
            if let Some(u) = it["url"].as_str() {
                what.push(u.to_string());
            }
            if let Some(st) = it["http_status"].as_u64() {
                what.push(format!("→ {st}"));
            }
            if let Some(sev) = it["severity"].as_str() {
                what.push(format!("[{sev}]"));
            }
            ui.label(RichText::new(what.join(" ")).monospace());
        });
        ui.horizontal_wrapped(|ui| {
            if let (Some(j), Some(q)) = (it["job_id"].as_i64(), it["job_seq"].as_u64()) {
                ui.label(RichText::new(format!("job {j} result #{q}")).weak());
            }
            if let Some(f) = flow {
                if ui.small_button(format!("Open flow #{f}")).clicked() {
                    act = Some(Box::new(move |a| {
                        a.open_in_history(f);
                    }));
                }
                if ui.small_button("Trace in Logger").clicked() {
                    act = Some(Box::new(move |a| a.logger_trace_flow(f)));
                }
                if ui.small_button("Send to Replay").clicked() {
                    act = Some(Box::new(move |a| a.backend.create_replay(f)));
                }
                if ui.small_button("Send to Intruder").clicked() {
                    act = Some(Box::new(move |a| a.fuzz_flow(f)));
                }
            }
            if let Some(f) = finding
                && ui.small_button(format!("Open finding #{f}")).clicked()
            {
                act = Some(Box::new(move |a| {
                    a.view = View::Findings;
                    a.findings_select(f);
                }));
            }
        });
        ui.separator();
        // Tags.
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("tags").weak());
            for t in strs(&it["tags"]) {
                if ui
                    .small_button(format!("{t} ✕"))
                    .on_hover_text("Remove this tag")
                    .clicked()
                {
                    act = Some(Box::new(move |a| {
                        a.organizer_change(id, json!({ "remove_tags": [t] }));
                    }));
                }
            }
            let r = ui.add(
                egui::TextEdit::singleline(&mut o.new_tag)
                    .hint_text("add tags")
                    .desired_width(crate::panes::z(120.0)),
            );
            if r.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                && !o.new_tag.trim().is_empty()
            {
                let tags = split_tags(&std::mem::take(&mut o.new_tag));
                act = Some(Box::new(move |a| {
                    a.organizer_change(id, json!({ "add_tags": tags }));
                }));
            }
        });
        // Collections.
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("collections").weak());
            let mine = strs(&it["collections"]);
            for c in &mine {
                if ui
                    .small_button(format!("{c} ✕"))
                    .on_hover_text("Take it out of this collection")
                    .clicked()
                {
                    let c = c.clone();
                    act = Some(Box::new(move |a| {
                        a.organizer_change(id, json!({ "remove_collections": [c] }));
                    }));
                }
            }
            ui.menu_button("Add to ▾", |ui| {
                for c in collections.iter().filter(|c| !mine.contains(c)) {
                    if ui.button(c).clicked() {
                        let c = c.clone();
                        act = Some(Box::new(move |a| {
                            a.organizer_change(id, json!({ "add_collections": [c] }));
                        }));
                        ui.close();
                    }
                }
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut o.new_collection)
                            .hint_text("new collection")
                            .desired_width(crate::panes::z(140.0)),
                    );
                    if ui.button("Add").clicked() && !o.new_collection.trim().is_empty() {
                        let c = std::mem::take(&mut o.new_collection).trim().to_string();
                        act = Some(Box::new(move |a| {
                            a.organizer_change(id, json!({ "add_collections": [c] }));
                        }));
                        ui.close();
                    }
                });
            });
        });
        // Links.
        ui.add_space(crate::panes::z(4.0));
        ui.label(RichText::new("links").weak());
        for l in it["links"].as_array().into_iter().flatten() {
            let (kind, value) = (s(l, "kind").to_string(), s(l, "value").to_string());
            ui.horizontal(|ui| {
                fixed(ui, 80.0, RichText::new(&kind).weak());
                if ui
                    .small_button("✕")
                    .on_hover_text("Remove this link")
                    .clicked()
                {
                    let (kind, value) = (kind.clone(), value.clone());
                    act = Some(Box::new(move |a| {
                        a.organizer_change(
                            id,
                            json!({ "remove_links": [{ "kind": kind, "value": value }] }),
                        );
                    }));
                }
                ui.add(egui::Label::new(RichText::new(&value).monospace()).truncate())
                    .on_hover_text(&value);
            });
        }
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("org-link-kind")
                .selected_text(LINK_KINDS[o.link_kind])
                .show_ui(ui, |ui| {
                    for (k, kind) in LINK_KINDS.iter().enumerate() {
                        ui.selectable_value(&mut o.link_kind, k, *kind);
                    }
                });
            let r = ui.add(
                egui::TextEdit::singleline(&mut o.link_value)
                    .hint_text(match LINK_KINDS[o.link_kind] {
                        "endpoint" => "https://host/path",
                        "identity" => "alice, admin, unauthenticated",
                        "finding" => "finding id",
                        _ => "CWE-639, IDOR, a check id",
                    })
                    .desired_width(crate::panes::z(220.0)),
            );
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Link").clicked() || enter) && !o.link_value.trim().is_empty() {
                let (kind, value) = (
                    LINK_KINDS[o.link_kind],
                    std::mem::take(&mut o.link_value).trim().to_string(),
                );
                act = Some(Box::new(move |a| {
                    a.organizer_change(
                        id,
                        json!({ "add_links": [{ "kind": kind, "value": value }] }),
                    );
                }));
            }
        });
        // Notes.
        ui.separator();
        let notes = d["notes"].as_array().cloned().unwrap_or_default();
        ui.label(RichText::new(format!("Notes ({})", notes.len())).weak());
        for n in &notes {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new(format!(
                        "{} · {}",
                        s(n, "author"),
                        clock(n["created_ms"].as_i64().unwrap_or(0))
                    ))
                    .weak()
                    .small(),
                );
                ui.add(egui::Label::new(s(n, "text")).wrap().selectable(true));
            });
        }
        ui.add(
            egui::TextEdit::multiline(&mut o.note)
                .hint_text("Add a note: what this shows, what to try next")
                .desired_rows(3)
                .desired_width(f32::INFINITY),
        );
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!o.note.trim().is_empty(), egui::Button::new("Add note"))
                .clicked()
            {
                let note = std::mem::take(&mut o.note).trim().to_string();
                act = Some(Box::new(move |a| {
                    a.organizer_change(id, json!({ "note": note }));
                }));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button(RichText::new("Delete item…").color(RED))
                    .on_hover_text("What it saved stays in the project")
                    .clicked()
                {
                    o.confirm = Some(Confirm::Item(id, s(it, "title").to_string()));
                }
            });
        });
        if let Some(a) = act {
            a(self);
        }
    }

    /// The deletion confirmation and the "Save to Organizer" form.
    pub(super) fn organizer_dialogs(&mut self, ctx: &egui::Context) {
        if let Some(c) = self.org.confirm.clone() {
            let mut decided = None;
            let r = egui::Modal::new(egui::Id::unique("org-confirm")).show(ctx, |ui| {
                ui.set_width(crate::panes::z(420.0));
                match &c {
                    Confirm::Item(id, title) => {
                        ui.heading(format!("Delete item #{id}?"));
                        ui.label(RichText::new(title).monospace());
                        ui.label(
                            RichText::new(
                                "Its tags, links and notes go; the flow, finding or result it \
                                 saved stays in the project.",
                            )
                            .weak(),
                        );
                    }
                    Confirm::Collection(name) => {
                        ui.heading(format!("Delete collection {name}?"));
                        ui.label(
                            RichText::new("Its items stay, in their other collections.").weak(),
                        );
                    }
                }
                ui.add_space(crate::panes::z(6.0));
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Delete").color(RED)).clicked() {
                        decided = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        decided = Some(false);
                    }
                });
            });
            if r.should_close() {
                decided.get_or_insert(false);
            }
            if let Some(yes) = decided {
                self.org.confirm = None;
                if yes {
                    match c {
                        Confirm::Item(id, _) => {
                            if self.org.selected == Some(id) {
                                self.org.selected = None;
                                self.org.detail = None;
                            }
                            self.org.marked.retain(|m| *m != id);
                            self.backend.organizer_delete(Some(id), None);
                        }
                        Confirm::Collection(name) => {
                            if self.org.collection.as_deref() == Some(name.as_str()) {
                                self.org.collection = None;
                            }
                            self.backend.organizer_delete(None, Some(name));
                        }
                    }
                }
            }
        }
        let collections = self.org.collections();
        let Some(f) = &mut self.org.save else { return };
        let mut decided = None;
        let r = egui::Modal::new(egui::Id::unique("org-save")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(460.0));
            ui.heading(format!("Save {} to the Organizer", f.target.label()));
            ui.label(
                RichText::new(
                    "Saving it again adds to the same item. The endpoint (and a finding's check) \
                     are linked for you.",
                )
                .weak(),
            );
            egui::Grid::new("org-save-grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Collection");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut f.collection)
                                .hint_text("none, or a name (created if new)")
                                .desired_width(crate::panes::z(260.0)),
                        );
                        ui.menu_button("▾", |ui| {
                            if collections.is_empty() {
                                ui.label(RichText::new("No collections yet").weak());
                            }
                            for c in &collections {
                                if ui.button(c).clicked() {
                                    f.collection = c.clone();
                                    ui.close();
                                }
                            }
                        });
                    });
                    ui.end_row();
                    ui.label("Tags");
                    ui.add(
                        egui::TextEdit::singleline(&mut f.tags)
                            .hint_text("idor, needs-retest")
                            .desired_width(crate::panes::z(300.0)),
                    );
                    ui.end_row();
                    ui.label("Highlight");
                    ui.horizontal(|ui| {
                        if swatch(ui, None, f.highlight.is_empty())
                            .on_hover_text("none")
                            .clicked()
                        {
                            f.highlight.clear();
                        }
                        for h in HIGHLIGHTS {
                            if swatch(ui, highlight_color(h), f.highlight == h)
                                .on_hover_text(h)
                                .clicked()
                            {
                                f.highlight = h.to_string();
                            }
                        }
                    });
                    ui.end_row();
                    ui.label("Note");
                    ui.add(
                        egui::TextEdit::multiline(&mut f.note)
                            .hint_text("why it matters (optional)")
                            .desired_rows(3)
                            .desired_width(crate::panes::z(300.0)),
                    );
                    ui.end_row();
                });
            if let Some(e) = &f.error {
                ui.label(RichText::new(e).color(RED));
            }
            ui.add_space(crate::panes::z(6.0));
            ui.horizontal(|ui| {
                if ui.add_enabled(!f.busy, egui::Button::new("Save")).clicked() {
                    decided = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    decided = Some(false);
                }
                if f.busy {
                    ui.spinner();
                }
            });
        });
        if r.should_close() && !f.busy {
            decided.get_or_insert(false);
        }
        match decided {
            Some(true) => {
                let mut item = match f.target {
                    SaveTarget::Flow(id) => json!({ "flow_id": id }),
                    SaveTarget::Finding(id) => json!({ "finding_id": id }),
                    SaveTarget::Result { job, seq } => json!({ "job_id": job, "job_seq": seq }),
                };
                let c = f.collection.trim();
                if !c.is_empty() {
                    item["collections"] = json!([c]);
                }
                item["tags"] = json!(split_tags(&f.tags));
                if !f.highlight.is_empty() {
                    item["highlight"] = json!(f.highlight);
                }
                if !f.note.trim().is_empty() {
                    item["note"] = json!(f.note.trim());
                }
                f.busy = true;
                f.error = None;
                self.backend.organizer_save(item);
            }
            Some(false) => self.org.save = None,
            None => {}
        }
    }
}

pub(super) fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n - 1).collect();
        t.push('…');
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lists_match_the_daemon() {
        assert_eq!(STATUSES, oxytalon_core::organizer::ORGANIZER_STATUSES);
        assert_eq!(HIGHLIGHTS, oxytalon_core::organizer::ORGANIZER_HIGHLIGHTS);
        assert_eq!(LINK_KINDS, oxytalon_core::organizer::ORGANIZER_LINK_KINDS);
        for h in HIGHLIGHTS {
            assert!(highlight_color(h).is_some(), "{h}");
        }
    }

    #[test]
    fn filters_marks_and_tags() {
        let mut o = OrganizerUi::default();
        assert!(!o.filtered());
        let f = o.filter();
        assert!(f["collection"].is_null() && f["status"].is_null() && f["text"].is_null());
        o.collection = Some("orders".into());
        o.status = "done".into();
        o.text = "  token ".into();
        let f = o.filter();
        assert_eq!(f["collection"], "orders");
        assert_eq!(f["status"], "done");
        assert_eq!(f["text"], "token");
        assert!(o.filtered());
        o.markdown = false;
        assert_eq!(o.export_spec()["format"], "json");
        o.clear_filters();
        assert!(!o.filtered());
        // Marks keep their order; the first is the baseline.
        o.toggle_mark(5);
        o.toggle_mark(2);
        o.toggle_mark(9);
        o.toggle_mark(2);
        assert_eq!(o.marked, [5, 9]);
        assert_eq!(
            split_tags("idor, needs-retest  x"),
            ["idor", "needs-retest", "x"]
        );
        assert_eq!(
            SaveTarget::Result { job: 3, seq: 7 }.label(),
            "job 3 result #7"
        );
    }
}
