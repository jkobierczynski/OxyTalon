//! The Logger's request table (Logger++-style): every request of every tool
//! in the columns a person picks, narrowed by a flow query, followed live.
//! A column is a field, a header, or what a regex captures. A filter with
//! its columns is saved as a view, and a filter can name a view (`#errors`).
//!
//! The daemon builds the rows (`LoggerTable`) and keeps the views; this
//! file asks for pages and draws them. Cells come from target traffic: they
//! are drawn as plain text.

use std::collections::HashMap;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use egui::{Color32, RichText, Sense};
use serde_json::{Value, json};

use super::history::mark_color;
use super::{AMBER, App, GREEN, RED, View};
use crate::client::LoggerCall;

/// Rows per page asked for.
const PAGE: usize = 200;
/// Rows kept (the oldest are dropped while following).
const MAX_ROWS: usize = 5000;
const POLL: Duration = Duration::from_millis(1500);
/// A filter change reloads after this pause in typing.
const DEBOUNCE: Duration = Duration::from_millis(400);
/// Rows an export asks for at most.
const EXPORT_MAX: usize = 100_000;
const ROW_H_PT: f32 = 20.0;
/// Narrowest column.
const MIN_COL: f32 = 24.0;
/// Characters of a cell drawn; the rest is on hover.
const CELL_CHARS: usize = 400;
/// Where a regex column looks: the daemon's name and its label.
const PARTS: [(&str, &str); 6] = [
    ("request", "Request"),
    ("request.head", "Request head"),
    ("request.body", "Request body"),
    ("response", "Response"),
    ("response.head", "Response head"),
    ("response.body", "Response body"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    Views,
    /// Save or delete a view, or reset them.
    SetView,
    /// The first page (replaces the rows).
    Reload,
    Older,
    /// What came after the newest row shown.
    Newer,
    Export,
}

/// A regex or header column being typed.
struct NewColumn {
    header: String,
    of_response: bool,
    title: String,
    part: usize,
    regex: String,
}

impl Default for NewColumn {
    fn default() -> Self {
        NewColumn {
            header: String::new(),
            of_response: true,
            title: String::new(),
            part: 3,
            regex: String::new(),
        }
    }
}

struct ExportForm {
    path: String,
    jsonl: bool,
    credentials: bool,
}

#[derive(Default)]
pub(super) struct TableUi {
    loaded: bool,
    /// The project's views and what a column can be (`GetLoggerViews`).
    views: Vec<Value>,
    views_default: bool,
    default_columns: Vec<Value>,
    /// Key, title and help of every field.
    fields: Vec<(String, String, String)>,
    /// The view the filter and columns came from.
    view: Option<String>,
    query: String,
    columns: Vec<Value>,
    /// The titles of the rows shown.
    titles: Vec<String>,
    rows: Vec<Value>,
    next: Option<i64>,
    pending: Vec<(Ask, Receiver<Result<Value, String>>)>,
    changed_at: Option<Instant>,
    last_poll: Option<Instant>,
    /// Column widths dragged, by title, at 100% zoom.
    widths: HashMap<String, f32>,
    resize_from: f32,
    selected: Option<i64>,
    columns_open: bool,
    new: NewColumn,
    /// The name typed for "Save as".
    save_as: Option<String>,
    confirm_delete: bool,
    export: Option<ExportForm>,
    /// The name being saved, the view shown once it is.
    saving: Option<String>,
    /// Why the last page could not be read (a filter or column refused).
    page_error: Option<String>,
    /// How the last save or export went.
    status: Option<(bool, String)>,
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// A cell as drawn, on one line.
fn cell_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "yes" } else { "no" }.into(),
        Value::String(s) => s
            .chars()
            .take(CELL_CHARS)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect(),
        other => other.to_string(),
    }
}

/// The width a column starts with.
fn default_width(column: &Value) -> f32 {
    match text(column) {
        "id" | "ms" | "ttfb" | "port" | "job" | "status" | "ext" | "params" | "tls" | "scheme" => {
            60.0
        }
        "time" | "component" | "method" | "length" | "req_length" | "version" => 75.0,
        "url" => 420.0,
        "path" | "title" | "location" | "error" | "comment" => 260.0,
        "host" => 180.0,
        _ => 150.0,
    }
}

/// What a column shows, for the column editor.
fn describe(column: &Value, fields: &[(String, String, String)]) -> (String, String) {
    if let Some(key) = column.as_str() {
        if let Some((_, title, help)) = fields.iter().find(|(k, _, _)| k == key) {
            return (title.clone(), help.clone());
        }
        let what = match key.split_once(':') {
            Some(("req", h)) => format!("Request header {h}"),
            Some((_, h)) => format!("Response header {h}"),
            None => String::new(),
        };
        return (key.into(), what);
    }
    let what = format!("{}: {}", text(&column["part"]), text(&column["regex"]));
    (text(&column["title"]).into(), what)
}

impl TableUi {
    /// The saved views were changed elsewhere: read them again when shown.
    pub(super) fn views_changed(&mut self) {
        self.loaded = false;
    }

    fn asking(&self, ask: Ask) -> bool {
        self.pending.iter().any(|(a, _)| *a == ask)
    }

    fn saved(&self) -> Option<&Value> {
        let name = self.view.as_deref()?;
        self.views.iter().find(|v| text(&v["name"]) == name)
    }

    /// A view's columns, the default ones when it names none.
    fn columns_of(&self, view: &Value) -> Vec<Value> {
        match view["columns"].as_array() {
            Some(c) if !c.is_empty() => c.clone(),
            _ => self.default_columns.clone(),
        }
    }

    /// The filter or columns differ from the view they came from.
    fn modified(&self) -> bool {
        self.saved().is_some_and(|v| {
            text(&v["query"]) != self.query.trim() || self.columns_of(v) != self.columns
        })
    }

    fn open_view(&mut self, name: &str) {
        self.view = Some(name.into());
        self.confirm_delete = false;
        self.save_as = None;
        self.saving = None;
        self.status = None;
        if let Some(v) = self.saved().cloned() {
            self.query = text(&v["query"]).into();
            self.columns = self.columns_of(&v);
        }
        self.changed();
    }

    fn changed(&mut self) {
        self.changed_at = Some(Instant::now());
    }

    fn request(&self, after: Option<i64>, newer: bool) -> Value {
        json!({
            "query": self.query.trim(),
            "columns": self.columns,
            "limit": PAGE,
            "after": after,
            "oldest_first": newer,
        })
    }

    fn save_request(&self, name: &str) -> Value {
        let columns = if self.columns == self.default_columns {
            &[]
        } else {
            self.columns.as_slice()
        };
        json!({"save": {"name": name, "query": self.query.trim(), "columns": columns}})
    }

    fn newest(&self) -> Option<i64> {
        self.rows.iter().filter_map(|r| r["id"].as_i64()).max()
    }

    fn on_views(&mut self, v: &Value) {
        self.views = v["views"].as_array().cloned().unwrap_or_default();
        self.views_default = v["is_default"] == true;
        self.default_columns = v["default_columns"].as_array().cloned().unwrap_or_default();
        self.fields = v["fields"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| {
                let t = |k: &str| text(&f[k]).to_string();
                (t("key"), t("title"), t("help"))
            })
            .collect();
        if self.columns.is_empty() {
            match self.views.first().map(|v| text(&v["name"]).to_string()) {
                Some(name) => self.open_view(&name),
                None => {
                    self.columns = self.default_columns.clone();
                    self.changed();
                }
            }
        } else if self.saved().is_none() {
            // Deleted: what is shown stays, as an unsaved filter.
            self.view = None;
        }
    }

    fn on_page(&mut self, ask: Ask, page: &Value) {
        let rows = page["rows"].as_array().cloned().unwrap_or_default();
        let next = page["next"].as_i64();
        match ask {
            Ask::Reload => {
                self.titles = page["columns"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| text(&c["title"]).to_string())
                    .collect();
                self.rows = rows;
                self.next = next;
            }
            Ask::Older => {
                self.rows.extend(rows);
                self.next = next;
            }
            _ => {
                let mut list: Vec<Value> = rows.into_iter().rev().collect();
                list.append(&mut self.rows);
                self.rows = list;
            }
        }
        if self.rows.len() > MAX_ROWS {
            self.rows.truncate(MAX_ROWS);
            self.next = self.rows.last().and_then(|r| r["id"].as_i64());
        }
    }

    fn width(&self, i: usize) -> f32 {
        let dragged = self.titles.get(i).and_then(|t| self.widths.get(t));
        dragged
            .copied()
            .unwrap_or_else(|| self.columns.get(i).map_or(150.0, default_width))
    }
}

impl App {
    fn log_table_ask(&mut self, ask: Ask, call: LoggerCall, req: Value) {
        let rx = self.backend.logger_json(call, req);
        self.logger.table.pending.push((ask, rx));
    }

    fn log_table_reload(&mut self) {
        let t = &mut self.logger.table;
        t.changed_at = None;
        t.last_poll = Some(Instant::now());
        // Pages for the filter before this one no longer count.
        t.pending
            .retain(|(a, _)| !matches!(a, Ask::Reload | Ask::Older | Ask::Newer));
        let req = t.request(None, false);
        self.log_table_ask(Ask::Reload, LoggerCall::Table, req);
    }

    /// Called every frame while the Logger shows its table.
    pub(super) fn log_table_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::Logger || !self.backend.is_connected() {
            return;
        }
        if !self.logger.table.loaded {
            self.logger.table.loaded = true;
            self.log_table_ask(Ask::Views, LoggerCall::Views, json!({}));
        }
        self.log_table_answers();
        let t = &self.logger.table;
        if let Some(at) = t.changed_at {
            match DEBOUNCE.checked_sub(at.elapsed()) {
                Some(left) => ctx.request_repaint_after(left),
                None => self.log_table_reload(),
            }
            return;
        }
        if !self.logger.live || t.columns.is_empty() {
            return;
        }
        ctx.request_repaint_after(POLL);
        let busy = t.asking(Ask::Reload) || t.asking(Ask::Newer);
        // A refused filter is not asked for again until it changes.
        if busy || t.page_error.is_some() || t.last_poll.is_some_and(|p| p.elapsed() < POLL) {
            return;
        }
        match t.newest() {
            None => self.log_table_reload(),
            Some(id) => {
                let req = t.request(Some(id), true);
                self.logger.table.last_poll = Some(Instant::now());
                self.log_table_ask(Ask::Newer, LoggerCall::Table, req);
            }
        }
    }

    fn log_table_answers(&mut self) {
        let t = &mut self.logger.table;
        let mut answers = Vec::new();
        t.pending.retain(|(ask, rx)| match rx.try_recv() {
            Ok(r) => {
                answers.push((*ask, r));
                false
            }
            Err(e) => e == std::sync::mpsc::TryRecvError::Empty,
        });
        for (ask, answer) in answers {
            match (ask, answer) {
                (Ask::Reload | Ask::Older, Err(e)) => t.page_error = Some(e),
                // Followed again at the next poll.
                (Ask::Newer, Err(_)) => {}
                (_, Err(e)) => t.status = Some((false, e)),
                (Ask::Views, Ok(v)) => t.on_views(&v),
                (Ask::SetView, Ok(v)) => {
                    if let Some(name) = t.saving.take() {
                        t.view = Some(name);
                    }
                    t.on_views(&v);
                    t.status = Some((true, "Views saved.".into()));
                }
                (Ask::Export, Ok(v)) => {
                    let Some(form) = t.export.take() else {
                        continue;
                    };
                    let path = form.path.trim();
                    t.status = Some(match std::fs::write(path, text(&v["content"])) {
                        Ok(()) => {
                            let more = if v["complete"] == true {
                                ""
                            } else {
                                " (more match than an export holds)"
                            };
                            let hidden = super::hidden::said_json(&v);
                            (
                                true,
                                format!("Wrote {} rows to {path}{more}{hidden}.", v["rows"]),
                            )
                        }
                        Err(e) => {
                            let why = format!("{path}: {e}");
                            t.export = Some(form);
                            (false, why)
                        }
                    });
                }
                (_, Ok(v)) => {
                    t.page_error = None;
                    t.on_page(ask, &v);
                }
            }
        }
    }

    pub(super) fn log_table_filters(&mut self, ui: &mut egui::Ui) {
        let mut set: Option<Value> = None;
        let t = &mut self.logger.table;
        ui.horizontal_wrapped(|ui| {
            ui.label("View");
            let mut open = None;
            let modified = t.modified();
            let shown = match &t.view {
                Some(v) if modified => format!("{v} (changed)"),
                Some(v) => v.clone(),
                None => "(unsaved)".into(),
            };
            egui::ComboBox::from_id_salt("log-table-view")
                .selected_text(shown)
                .show_ui(ui, |ui| {
                    for v in &t.views {
                        let name = text(&v["name"]);
                        let query = match text(&v["query"]) {
                            "" => "every request",
                            q => q,
                        };
                        if ui
                            .selectable_label(t.view.as_deref() == Some(name), name)
                            .on_hover_text(query)
                            .clicked()
                        {
                            open = Some(name.to_string());
                        }
                    }
                });
            if let Some(name) = open {
                t.open_view(&name);
            }
            if let Some(name) = t.view.clone() {
                if ui
                    .add_enabled(modified, egui::Button::new("Save"))
                    .on_hover_text("Keep this filter and these columns in the view")
                    .clicked()
                {
                    set = Some(t.save_request(&name));
                }
                let label = if t.confirm_delete {
                    RichText::new("Delete it?").color(RED)
                } else {
                    RichText::new("Delete")
                };
                if ui.button(label).clicked() {
                    if t.confirm_delete {
                        t.saving = None;
                        set = Some(json!({ "delete": name }));
                    }
                    t.confirm_delete = !t.confirm_delete;
                }
            }
            match &mut t.save_as {
                None => {
                    if ui
                        .button("Save as…")
                        .on_hover_text("Save this filter and these columns as a view of its own")
                        .clicked()
                    {
                        t.save_as = Some(String::new());
                    }
                }
                Some(name) => {
                    let r = ui.add(
                        egui::TextEdit::singleline(name)
                            .hint_text("name (a-z, 0-9, -)")
                            .desired_width(crate::panes::z(130.0)),
                    );
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let name = name.trim().to_string();
                    let save = ui
                        .add_enabled(!name.is_empty(), egui::Button::new("Save view"))
                        .clicked();
                    let cancel = ui.button("Cancel").clicked();
                    if !name.is_empty() && (save || enter) {
                        set = Some(t.save_request(&name));
                        t.saving = Some(name);
                        t.save_as = None;
                    } else if cancel {
                        t.save_as = None;
                    }
                }
            }
            ui.separator();
            ui.toggle_value(&mut t.columns_open, "Columns…")
                .on_hover_text("Choose fields, headers and values captured by a regex");
            if ui.button("Export…").clicked() {
                let path = crate::config::default_export_path("oxytalon-log.csv");
                t.export = Some(ExportForm {
                    path: path.display().to_string(),
                    jsonl: false,
                    credentials: false,
                });
            }
            if ui.button("Reload").clicked() {
                t.changed_at = Some(Instant::now() - DEBOUNCE);
            }
        });
        ui.horizontal(|ui| {
            ui.label("Filter");
            let r = ui
                .add(
                    egui::TextEdit::singleline(&mut t.query)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("status>=500 host:*.acme.test NOT #auth")
                        .desired_width(ui.available_width() - crate::panes::z(8.0)),
                )
                .on_hover_text(
                    "A flow query, as in History. #name stands for the filter of that saved view.",
                );
            if r.changed() {
                t.changed();
            }
        });
        if let Some(e) = &t.page_error {
            ui.label(RichText::new(e).color(RED));
        }
        if let Some((ok, message)) = &t.status {
            ui.label(RichText::new(message).color(if *ok { GREEN } else { RED }));
        }
        if let Some(change) = set {
            self.log_table_ask(Ask::SetView, LoggerCall::SetView, change);
        }
        self.log_table_columns(ui.ctx());
        self.log_table_export(ui.ctx());
    }

    /// The column editor.
    fn log_table_columns(&mut self, ctx: &egui::Context) {
        let t = &mut self.logger.table;
        if !t.columns_open {
            return;
        }
        let mut open = true;
        let before = t.columns.clone();
        egui::Window::new("Table columns")
            .open(&mut open)
            .default_width(460.0)
            .show(ctx, |ui| {
                enum Edit {
                    Up(usize),
                    Down(usize),
                    Remove(usize),
                }
                let mut edit = None;
                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        egui::Grid::new("log-table-columns")
                            .num_columns(3)
                            .striped(true)
                            .show(ui, |ui| {
                                for (i, c) in t.columns.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        let up = egui::Button::new("▲").small();
                                        if ui.add_enabled(i > 0, up).clicked() {
                                            edit = Some(Edit::Up(i));
                                        }
                                        let down = egui::Button::new("▼").small();
                                        let last = i + 1 == t.columns.len();
                                        if ui.add_enabled(!last, down).clicked() {
                                            edit = Some(Edit::Down(i));
                                        }
                                        let only = t.columns.len() == 1;
                                        let remove = egui::Button::new("✖").small();
                                        if ui
                                            .add_enabled(!only, remove)
                                            .on_hover_text("Remove this column")
                                            .clicked()
                                        {
                                            edit = Some(Edit::Remove(i));
                                        }
                                    });
                                    let (title, what) = describe(c, &t.fields);
                                    ui.label(title);
                                    ui.add(egui::Label::new(RichText::new(what).weak()).truncate());
                                    ui.end_row();
                                }
                            });
                    });
                match edit {
                    Some(Edit::Up(i)) => t.columns.swap(i, i - 1),
                    Some(Edit::Down(i)) => t.columns.swap(i, i + 1),
                    Some(Edit::Remove(i)) => {
                        t.columns.remove(i);
                    }
                    None => {}
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.menu_button("Add field ▾", |ui| {
                        egui::ScrollArea::vertical()
                            .max_height(360.0)
                            .show(ui, |ui| {
                                for (key, title, help) in &t.fields {
                                    let key = Value::from(key.as_str());
                                    if !t.columns.contains(&key)
                                        && ui.button(title).on_hover_text(help).clicked()
                                    {
                                        t.columns.push(key);
                                        ui.close();
                                    }
                                }
                            });
                    });
                    if ui.button("Default columns").clicked() {
                        t.columns = t.default_columns.clone();
                    }
                });
                ui.horizontal(|ui| {
                    let n = &mut t.new;
                    ui.label("Header");
                    ui.selectable_value(&mut n.of_response, false, "request");
                    ui.selectable_value(&mut n.of_response, true, "response");
                    ui.add(
                        egui::TextEdit::singleline(&mut n.header)
                            .hint_text("X-Request-Id")
                            .desired_width(150.0),
                    );
                    let name = n.header.trim();
                    if ui
                        .add_enabled(!name.is_empty(), egui::Button::new("Add"))
                        .clicked()
                    {
                        let side = if n.of_response { "resp" } else { "req" };
                        t.columns.push(format!("{side}:{name}").into());
                        n.header.clear();
                    }
                });
                ui.horizontal(|ui| {
                    let n = &mut t.new;
                    ui.label("Regex");
                    ui.add(
                        egui::TextEdit::singleline(&mut n.title)
                            .hint_text("title")
                            .desired_width(80.0),
                    );
                    egui::ComboBox::from_id_salt("log-table-part")
                        .selected_text(PARTS[n.part].1)
                        .show_ui(ui, |ui| {
                            for (i, (_, label)) in PARTS.iter().enumerate() {
                                ui.selectable_value(&mut n.part, i, *label);
                            }
                        });
                    ui.add(
                        egui::TextEdit::singleline(&mut n.regex)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("name=\"csrf\" value=\"([^\"]+)\"")
                            .desired_width(180.0),
                    )
                    .on_hover_text(
                        "The cell is what the first capture group matched, or the whole match. \
                         Bodies are decoded first.",
                    );
                    let ready = !n.title.trim().is_empty() && !n.regex.is_empty();
                    if ui.add_enabled(ready, egui::Button::new("Add")).clicked() {
                        t.columns.push(json!({
                            "title": n.title.trim(),
                            "part": PARTS[n.part].0,
                            "regex": n.regex,
                        }));
                        n.title.clear();
                        n.regex.clear();
                    }
                });
                // A refused column is named here too, where it was added.
                if let Some(e) = &t.page_error {
                    ui.label(RichText::new(e).color(RED));
                }
                ui.label(
                    RichText::new("Save the view to keep its columns with the project.").weak(),
                );
            });
        t.columns_open = open;
        if t.columns != before {
            t.changed();
        }
    }

    fn log_table_export(&mut self, ctx: &egui::Context) {
        let t = &mut self.logger.table;
        let busy = t.asking(Ask::Export);
        let Some(form) = &mut t.export else { return };
        let mut done = None;
        let r = egui::Modal::new(egui::Id::unique("log-table-export")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(460.0));
            ui.heading("Export the table");
            ui.label(
                RichText::new("Every request the filter selects, in these columns, newest first.")
                    .weak(),
            );
            ui.horizontal(|ui| {
                for (jsonl, label, ext) in [(false, "CSV", "csv"), (true, "JSON lines", "jsonl")] {
                    if ui
                        .add(egui::RadioButton::new(form.jsonl == jsonl, label))
                        .clicked()
                    {
                        let old = if form.jsonl { ".jsonl" } else { ".csv" };
                        if let Some(stem) = form.path.strip_suffix(old) {
                            form.path = format!("{stem}.{ext}");
                        }
                        form.jsonl = jsonl;
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("File");
                ui.add(
                    egui::TextEdit::singleline(&mut form.path)
                        .desired_width(crate::panes::z(360.0)),
                );
            });
            super::hidden::switch(ui, &mut form.credentials);
            ui.label(RichText::new("On this machine; an existing file is replaced.").weak());
            if let Some((false, e)) = &t.status {
                ui.label(RichText::new(e).color(RED));
            }
            ui.horizontal(|ui| {
                let ready = !busy && !form.path.trim().is_empty();
                if ui.add_enabled(ready, egui::Button::new("Export")).clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
                if busy {
                    ui.spinner();
                }
            });
        });
        if r.should_close() {
            done.get_or_insert(false);
        }
        match done {
            None => {}
            Some(false) => {
                t.export = None;
                t.pending.retain(|(a, _)| *a != Ask::Export);
            }
            Some(true) => {
                let req = json!({
                    "query": t.query.trim(),
                    "columns": t.columns,
                    "format": if form.jsonl { "jsonl" } else { "csv" },
                    "max": EXPORT_MAX,
                    "include_credentials": form.credentials,
                });
                t.status = None;
                self.log_table_ask(Ask::Export, LoggerCall::Export, req);
            }
        }
    }

    pub(super) fn log_table_rows(&mut self, ui: &mut egui::Ui) {
        let t = &mut self.logger.table;
        ui.horizontal(|ui| {
            ui.strong("Requests");
            let n = t.rows.len();
            let more = if t.next.is_some() {
                " (more below)"
            } else {
                ""
            };
            let s = if n == 1 { "" } else { "s" };
            ui.label(RichText::new(format!("{n} row{s}, newest first{more}")).weak());
            if t.changed_at.is_some() || t.asking(Ask::Reload) {
                ui.spinner();
            }
        });
        if t.rows.is_empty() {
            if t.loaded && !t.asking(Ask::Reload) && t.page_error.is_none() {
                ui.label(RichText::new("No request matches this filter yet.").weak());
            }
            return;
        }
        let widths: Vec<f32> = (0..t.titles.len()).map(|i| t.width(i)).collect();
        let total: f32 = widths.iter().map(|w| crate::panes::z(*w)).sum();
        let mut picked = None;
        let mut older = false;
        let mut then: Option<super::logger::Then> = None;
        // The header scrolls sideways with the rows, and stays on top.
        egui::ScrollArea::horizontal()
            .id_salt("log-table-wide")
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.set_width(total.max(ui.available_width()));
                log_table_header(ui, t, &widths);
                (picked, older, then) = log_table_body(ui, t, &widths);
            });
        if older && let Some(after) = t.next.filter(|_| !t.asking(Ask::Older)) {
            let req = t.request(Some(after), false);
            self.log_table_ask(Ask::Older, LoggerCall::Table, req);
        }
        if let Some(id) = picked {
            self.logger.table.selected = Some(id);
            self.logger_select(("request".into(), id), Some((id, 0)), false);
        }
        if let Some(f) = then {
            f(self);
        }
    }
}

fn row_h() -> f32 {
    crate::panes::z(ROW_H_PT)
}

/// Titles, with the right edge of each to drag.
fn log_table_header(ui: &mut egui::Ui, t: &mut TableUi, widths: &[f32]) {
    let size = egui::vec2(ui.available_width(), row_h());
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let color = ui.visuals().text_color();
    let mut x = rect.left() + 4.0;
    for (i, w) in widths.iter().enumerate() {
        let w = crate::panes::z(*w);
        let cell = egui::Rect::from_min_max(
            egui::pos2(x, rect.top()),
            egui::pos2(x + w - 8.0, rect.bottom()),
        );
        ui.painter()
            .with_clip_rect(cell.intersect(ui.clip_rect()))
            .text(
                cell.left_center(),
                egui::Align2::LEFT_CENTER,
                &t.titles[i],
                crate::fonts::body(13.0),
                color,
            );
        x += w;
        let handle = egui::Rect::from_min_max(
            egui::pos2(x - 8.0, rect.top()),
            egui::pos2(x, rect.bottom()),
        );
        let h = ui
            .interact(
                handle,
                ui.scope_id().with(("log-table-resize", i)),
                Sense::click_and_drag(),
            )
            .on_hover_cursor(egui::CursorIcon::ResizeColumn)
            .on_hover_text("Drag to resize, double-click for the default width");
        if h.hovered() || h.dragged() {
            let line = egui::Stroke::new(1.0, ui.visuals().weak_text_color());
            ui.painter().vline(x - 5.0, rect.y_range(), line);
        }
        if h.drag_started() {
            t.resize_from = widths[i];
        }
        if h.dragged()
            && let (Some(from), Some(to)) = (
                ui.input(|inp| inp.pointer.press_origin()),
                h.interact_pointer_pos(),
            )
        {
            // Kept at 100%: the drag is divided by the pane's zoom.
            let width = t.resize_from + (to.x - from.x) / crate::panes::scale();
            t.widths.insert(t.titles[i].clone(), width.max(MIN_COL));
        }
        if h.double_clicked() {
            t.widths.remove(&t.titles[i]);
        }
    }
}

/// The rows; gives the row picked, whether the last row came into view, and
/// what a row's menu asked for.
fn log_table_body(
    ui: &mut egui::Ui,
    t: &TableUi,
    widths: &[f32],
) -> (Option<i64>, bool, Option<super::logger::Then>) {
    let font = crate::fonts::code(12.5);
    let color = ui.visuals().text_color();
    let id_of = |r: &Value| r["id"].as_i64().unwrap_or(0);
    let current = t
        .selected
        .and_then(|id| t.rows.iter().position(|r| id_of(r) == id));
    let keys = crate::nav::ListNav::begin(ui, 0..t.rows.len(), current);
    let mut picked = keys.pick.map(|i| id_of(&t.rows[i]));
    let mut older = false;
    let mut then: Option<super::logger::Then> = None;
    let count = t.rows.len() + usize::from(t.next.is_some());
    let keep = crate::panes::rows(ui, "log-table", row_h());
    let mut area = keep.area(
        egui::ScrollArea::vertical()
            .id_salt("log-table-rows")
            .auto_shrink(false),
    );
    if let Some(y) = keys.index.and_then(|i| {
        let step = row_h() + ui.spacing().item_spacing.y;
        crate::nav::reveal(keep.offset, ui.available_height(), i, step)
    }) {
        area = area.vertical_scroll_offset(y);
    }
    let selected_bg = ui.visuals().selection.bg_fill;
    let hover_bg = ui.visuals().widgets.hovered.weak_bg_fill;
    let shown = area.show_rows(ui, row_h(), count, |ui, range| {
        for k in range {
            let Some(row) = t.rows.get(k) else {
                // The last row, scrolled into view: load the page before.
                ui.label(RichText::new("Loading older requests…").weak());
                older = t.page_error.is_none();
                continue;
            };
            let id = id_of(row);
            let size = egui::vec2(ui.available_width(), row_h());
            let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
            if let Some(c) = mark_color(text(&row["highlight"])) {
                ui.painter().rect_filled(rect, 0.0, c.gamma_multiply(0.25));
            }
            if t.selected == Some(id) {
                ui.painter().rect_filled(rect, 2.0, selected_bg);
            } else if resp.hovered() {
                ui.painter().rect_filled(rect, 2.0, hover_bg);
            }
            let mut x = rect.left() + 4.0;
            let mut under = None;
            for (i, w) in widths.iter().enumerate() {
                let w = crate::panes::z(*w);
                let cell = egui::Rect::from_min_max(
                    egui::pos2(x, rect.top()),
                    egui::pos2(x + w - 8.0, rect.bottom()),
                );
                x += w;
                if !ui.is_rect_visible(cell) {
                    continue;
                }
                let value = &row["cells"][i];
                let c = match (t.columns.get(i).map(text), value.as_i64()) {
                    (Some("status"), Some(s)) => status_color(s, color),
                    (Some("error"), _) => RED,
                    _ => color,
                };
                let full = cell_text(value);
                if resp
                    .hover_pos()
                    .is_some_and(|p| cell.x_range().contains(p.x))
                {
                    under = Some(full.clone());
                }
                let is_time = t.columns.get(i).map(text) == Some("time");
                let shown = if is_time { time_of_day(&full) } else { &full };
                ui.painter()
                    .with_clip_rect(cell.intersect(ui.clip_rect()))
                    .text(
                        cell.left_center(),
                        egui::Align2::LEFT_CENTER,
                        shown,
                        font.clone(),
                        c,
                    );
            }
            if resp.clicked() || resp.secondary_clicked() {
                picked = Some(id);
            }
            resp.context_menu(|ui| {
                if ui.button("Open in History").clicked() {
                    then = Some(Box::new(move |a| a.open_in_history(id)));
                    ui.close();
                }
                if ui.button("Send to Replay").clicked() {
                    then = Some(Box::new(move |a| a.backend.create_replay(id)));
                    ui.close();
                }
                if ui.button("Copy row").clicked() {
                    let cells = row["cells"].as_array().into_iter().flatten();
                    let line: Vec<String> = cells.map(cell_text).collect();
                    ui.copy_text(line.join("\t"));
                    ui.close();
                }
            });
            if let Some(full) = under.filter(|u| !u.is_empty()) {
                resp.on_hover_text(full);
            }
        }
    });
    keep.shown(ui, shown.state.clamped_offset().y);
    (picked, older, then)
}

/// The time of day of an RFC 3339 time (the date shows on hover).
fn time_of_day(time: &str) -> &str {
    time.get(11..19).unwrap_or(time)
}

fn status_color(status: i64, plain: Color32) -> Color32 {
    match status {
        200..=299 => GREEN,
        400..=499 => AMBER,
        500..=599 => RED,
        _ => plain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_cut_to_the_time_of_day() {
        assert_eq!(time_of_day("2026-12-24T01:46:39Z"), "01:46:39");
        assert_eq!(time_of_day("é"), "é");
    }

    fn views() -> Value {
        json!({
            "is_default": true,
            "views": [
                {"name": "traffic", "query": "", "columns": []},
                {"name": "errors", "query": "status>=500", "columns": ["id", "error"]},
            ],
            "default_columns": ["id", "status"],
            "fields": [{"key": "id", "title": "#", "help": "Flow id"}],
        })
    }

    fn page(ids: &[i64], next: Option<i64>) -> Value {
        let rows: Vec<Value> = ids.iter().map(|i| json!({"id": i, "cells": [i]})).collect();
        json!({"columns": [{"title": "#", "column": "id"}], "rows": rows, "next": next})
    }

    #[test]
    fn a_view_fills_the_filter_and_columns_and_says_when_they_differ() {
        let mut t = TableUi::default();
        t.on_views(&views());
        assert_eq!(t.view.as_deref(), Some("traffic"));
        assert_eq!(t.columns, [json!("id"), json!("status")]);
        assert!(!t.modified() && t.changed_at.is_some());
        t.open_view("errors");
        assert_eq!(t.request(None, false)["query"], "status>=500");
        assert_eq!(t.request(None, false)["columns"], json!(["id", "error"]));
        t.columns.push(json!("req:Cookie"));
        assert!(t.modified());
        assert_eq!(
            t.save_request("errors")["save"]["columns"],
            json!(["id", "error", "req:Cookie"])
        );
        // The default columns are saved as such, so they follow them.
        t.columns = t.default_columns.clone();
        assert_eq!(t.save_request("x")["save"]["columns"], json!([]));
        // Deleting the view keeps what is on screen.
        let mut gone = views();
        gone["views"].as_array_mut().unwrap().pop();
        t.on_views(&gone);
        assert_eq!((t.view.clone(), t.query.as_str()), (None, "status>=500"));
    }

    #[test]
    fn pages_go_below_and_new_requests_on_top() {
        let ids = |t: &TableUi| -> Vec<i64> {
            t.rows.iter().map(|r| r["id"].as_i64().unwrap()).collect()
        };
        let mut t = TableUi::default();
        t.on_page(Ask::Reload, &page(&[9, 8], Some(8)));
        t.on_page(Ask::Older, &page(&[5], None));
        t.on_page(Ask::Newer, &page(&[10, 12], Some(12)));
        assert_eq!(ids(&t), [12, 10, 9, 8, 5]);
        assert_eq!((t.newest(), t.next), (Some(12), None));
        // Rows dropped at the end can be loaded again.
        let many: Vec<i64> = (13..13 + MAX_ROWS as i64).collect();
        t.on_page(Ask::Newer, &page(&many, None));
        assert_eq!((t.rows.len(), t.next), (MAX_ROWS, Some(13)));
    }

    #[test]
    fn cells_are_one_line_of_text() {
        assert_eq!(cell_text(&json!("a\r\nb\u{1b}")), "a  b ");
        assert_eq!(cell_text(&json!(12)), "12");
        assert_eq!(cell_text(&Value::Null), "");
        assert_eq!(describe(&json!("resp:Via"), &[]).1, "Response header Via");
    }
}
