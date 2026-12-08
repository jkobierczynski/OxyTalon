//! The Imports view: import an OpenAPI 3, Swagger 2, HAR or Postman
//! collection file (by path,
//! or dropped on the window), preview it, and browse past imports. Each
//! imported request is a flow that was never sent. Click one to open it in
//! History, or scan them all with **Active scan…**.
//!
//! The file is read here, not by the daemon, so this also works with a
//! remote daemon.

use egui::{Color32, RichText};
use oxytalon_api::pb;

use super::{AMBER, App, GREEN, RED, View};
use crate::client::{ApiError, Reply};

/// Height of one request row.
const ROW_HEIGHT: f32 = 20.0;
/// Flow ids in an `OR` filter for "Show in History".
const FILTER_IDS: usize = 300;

#[derive(Default)]
pub struct ImportsUi {
    list: Vec<pb::ImportSummary>,
    loaded: bool,
    selected: Option<i64>,
    detail: Option<pb::GetImportReply>,
    path: String,
    /// A Postman environment file; its values override the collection's.
    env_path: String,
    name: String,
    base_url: String,
    include_unsafe: bool,
    busy: bool,
    /// The last preview, or the last import with its scope warnings.
    report: Option<pb::ImportApiReply>,
    error: Option<String>,
}

/// A History filter that matches these flows.
fn history_filter(ids: &[i64]) -> String {
    let (Some(min), Some(max)) = (ids.iter().min(), ids.iter().max()) else {
        return String::new();
    };
    if (max - min + 1) as usize == ids.len() {
        return if min == max {
            format!("id={min}")
        } else {
            format!("id>={min} AND id<={max}")
        };
    }
    ids.iter()
        .take(FILTER_IDS)
        .map(|id| format!("id={id}"))
        .collect::<Vec<_>>()
        .join(" OR ")
}

impl App {
    pub(super) fn imports_tick(&mut self, ctx: &egui::Context) {
        if self.view != View::Imports {
            return;
        }
        let dropped = ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf()));
        if let Some(p) = dropped {
            self.imports.path = p.display().to_string();
            self.imports.name.clear();
            self.imports.error = None;
        }
        if !self.imports.loaded && self.backend.is_connected() {
            self.imports.loaded = true;
            self.backend.list_imports();
        }
    }

    pub(super) fn imports_reset(&mut self) {
        self.imports = ImportsUi::default();
    }

    pub(super) fn imports_reply(&mut self, r: Reply) {
        match r {
            Reply::Imports(list) => {
                self.imports.list = list;
                if self.imports.selected.is_none()
                    && let Some(id) = self.imports.list.first().map(|i| i.id)
                {
                    self.select_import(id);
                }
            }
            Reply::Import(d) => {
                if d.import.as_ref().map(|i| i.id) == self.imports.selected {
                    self.imports.detail = Some(*d);
                }
            }
            Reply::Imported(r) => {
                self.imports.busy = false;
                self.imports.error = None;
                if let Some(id) = r.import.as_ref().map(|i| i.id) {
                    self.select_import(id);
                    self.backend.list_imports();
                    self.log.info(format!(
                        "imported {} request(s) as import {id}",
                        r.operations.len()
                    ));
                }
                self.imports.report = Some(*r);
            }
            _ => {}
        }
    }

    pub(super) fn imports_error(&mut self, op: &str, err: &ApiError) {
        if op == "ImportApi" {
            self.imports.busy = false;
            self.imports.error = Some(err.message.clone());
        }
    }

    fn select_import(&mut self, id: i64) {
        if self.imports.selected != Some(id) {
            self.imports.selected = Some(id);
            self.imports.detail = None;
            // A preview or another import's warnings no longer apply.
            if self
                .imports
                .report
                .as_ref()
                .and_then(|r| r.import.as_ref())
                .is_none_or(|i| i.id != id)
            {
                self.imports.report = None;
            }
        }
        self.backend.get_import(id);
    }

    fn start_import(&mut self, dry_run: bool) {
        let u = &mut self.imports;
        let path = std::path::PathBuf::from(u.path.trim().trim_matches('"'));
        let name = match u.name.trim() {
            "" => path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "import".into()),
            n => n.to_string(),
        };
        let base = Some(u.base_url.trim().to_string()).filter(|b| !b.is_empty());
        let env_path =
            Some(std::path::PathBuf::from(u.env_path.trim())).filter(|p| !p.as_os_str().is_empty());
        u.busy = true;
        u.error = None;
        self.backend
            .import_api(path, name, base, u.include_unsafe, dry_run, env_path);
    }

    pub(super) fn imports_view(&mut self, ui: &mut egui::Ui) {
        egui::Panel::left("imports-list")
            .resizable(true)
            .default_size(340.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.import_form(ui);
                ui.separator();
                self.import_list(ui);
            });
        let report_applies = self.imports.report.as_ref().is_some_and(|r| {
            r.import.is_none() || r.import.as_ref().map(|i| i.id) == self.imports.selected
        });
        if report_applies {
            let r = self.imports.report.clone().unwrap_or_default();
            self.import_report(ui, &r);
        } else if let Some(d) = self.imports.detail.clone() {
            self.import_detail(ui, &d);
        } else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    "Import an OpenAPI 3 or Swagger 2 description (JSON or YAML), or a HAR \
                     capture. Each operation becomes a request in History that was never sent: \
                     replay it, fuzz it or scan it.",
                );
            });
        }
    }

    fn import_form(&mut self, ui: &mut egui::Ui) {
        ui.heading("Import a file");
        ui.label(
            RichText::new("OpenAPI 3, Swagger 2 (JSON or YAML), HAR or a Postman collection. Type the path or drop the file on this window.")
                .weak(),
        );
        let u = &mut self.imports;
        egui::Grid::new("import-form")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("File");
                ui.add(
                    egui::TextEdit::singleline(&mut u.path)
                        .hint_text(if cfg!(windows) {
                            "C:\\Users\\me\\openapi.yaml"
                        } else {
                            "/home/me/openapi.yaml"
                        })
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut u.name)
                        .hint_text("default: the file name")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
                ui.label("Base URL").on_hover_text(
                    "Where the requests go. Its scheme, host and port replace the file's; a path \
                     replaces the API's base path. Needed when the file names no server or a \
                     relative one, or to point a HAR at a new lab.",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut u.base_url)
                        .hint_text("https://LAB.web-security-academy.net")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
                ui.label("Environment").on_hover_text(
                    "A Postman environment file; its enabled values override the \
                     collection's own variables (Postman collections only).",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut u.env_path)
                        .hint_text("optional; the file, by path")
                        .desired_width(f32::INFINITY),
                );
                ui.end_row();
            });
        ui.checkbox(&mut u.include_unsafe, "Include PUT, PATCH and DELETE")
            .on_hover_text(
                "Left out by default, so a scan over the import does not change or delete data. \
                 HAR entries are always kept.",
            );
        let ready = !u.path.trim().is_empty() && !u.busy && self.backend.is_connected();
        let mut go = None;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(ready, egui::Button::new("Preview"))
                .on_hover_text("Show what would be imported; record nothing")
                .clicked()
            {
                go = Some(true);
            }
            if ui
                .add_enabled(ready, egui::Button::new("Import"))
                .on_hover_text("Record each request as a flow (nothing is sent)")
                .clicked()
            {
                go = Some(false);
            }
            if self.imports.busy {
                ui.spinner();
            } else if self.imports.path.trim().is_empty() {
                ui.label(RichText::new("choose a file first").weak());
            }
        });
        if let Some(e) = &self.imports.error {
            ui.label(RichText::new(e).color(RED));
        }
        if let Some(dry_run) = go {
            self.start_import(dry_run);
        }
    }

    fn import_list(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Imports");
            if ui.small_button("Refresh").clicked() {
                self.backend.list_imports();
            }
        });
        if self.imports.list.is_empty() {
            ui.label(RichText::new("none yet").color(Color32::GRAY));
            return;
        }
        let mut pick = None;
        egui::ScrollArea::vertical()
            .id_salt("imports-scroll")
            .show(ui, |ui| {
                for i in &self.imports.list {
                    let title = i
                        .title
                        .as_deref()
                        .map(|t| format!(" · {t}"))
                        .unwrap_or_default();
                    let text = format!(
                        "#{}  {}\n{}{title} · {} request(s) · {} left out",
                        i.id, i.name, i.kind, i.operations, i.skipped
                    );
                    if ui
                        .selectable_label(self.imports.selected == Some(i.id), text)
                        .clicked()
                    {
                        pick = Some(i.id);
                    }
                }
            });
        if let Some(id) = pick {
            self.select_import(id);
        }
    }

    /// A preview, or an import just made (with its scope warnings).
    fn import_report(&mut self, ui: &mut egui::Ui, r: &pb::ImportApiReply) {
        let title = r
            .title
            .as_deref()
            .map(|t| format!(", {t}"))
            .unwrap_or_default();
        match &r.import {
            Some(i) => {
                ui.heading(format!("Import #{} — {}", i.id, i.name));
                ui.label(
                    RichText::new(format!(
                        "Imported {} request(s) ({}{title}). Nothing was sent.",
                        r.operations.len(),
                        r.kind
                    ))
                    .color(GREEN),
                );
                self.import_actions(ui, &r.operations, &i.name);
            }
            None => {
                ui.heading("Preview");
                ui.label(format!(
                    "Would import {} request(s) ({}{title}). Nothing is recorded until you press Import.",
                    r.operations.len(),
                    r.kind
                ));
            }
        }
        if !r.out_of_scope.is_empty() {
            ui.label(
                RichText::new(
                    "Outside scope: sending these will be refused. Set a base URL, or open an \
                     engagement that allows them.",
                )
                .color(AMBER),
            );
            for h in &r.out_of_scope {
                ui.label(
                    RichText::new(format!(
                        "  {} ({} request(s)): {}",
                        h.host, h.requests, h.reason
                    ))
                    .color(AMBER),
                );
            }
        }
        self.import_skipped(ui, &r.skipped);
        ui.separator();
        self.import_rows(ui, &r.operations);
    }

    fn import_detail(&mut self, ui: &mut egui::Ui, d: &pb::GetImportReply) {
        let Some(i) = &d.import else { return };
        ui.heading(format!("Import #{} — {}", i.id, i.name));
        let title = i
            .title
            .as_deref()
            .map(|t| format!(" · {t}"))
            .unwrap_or_default();
        ui.label(
            RichText::new(format!(
                "{}{title} · {} request(s) · {} left out · by {}",
                i.kind, i.operations, i.skipped, i.created_by
            ))
            .weak(),
        );
        self.import_actions(ui, &d.operations, &i.name);
        self.import_skipped(ui, &d.skipped);
        ui.separator();
        self.import_rows(ui, &d.operations);
    }

    fn import_actions(&mut self, ui: &mut egui::Ui, ops: &[pb::ImportOperation], name: &str) {
        let ids: Vec<i64> = ops.iter().filter_map(|o| o.flow_id).collect();
        ui.horizontal(|ui| {
            if self.modules.has_action("active.scan_flows")
                && ui
                    .add_enabled(!ids.is_empty(), egui::Button::new("Active scan…"))
                    .on_hover_text("Scan every request of this import (you review the plan first)")
                    .clicked()
            {
                self.open_active_flows(ids.clone(), format!("{name} ({} request(s))", ids.len()));
            }
            if ui
                .add_enabled(!ids.is_empty(), egui::Button::new("Show in History"))
                .on_hover_text("Filter History to these requests")
                .clicked()
            {
                self.filter_input = history_filter(&ids);
                self.apply_filter();
                self.view = View::History;
            }
        });
    }

    fn import_skipped(&self, ui: &mut egui::Ui, skipped: &[pb::ImportSkipped]) {
        if skipped.is_empty() {
            return;
        }
        egui::CollapsingHeader::new(format!("Left out ({})", skipped.len()))
            .id_salt("import-skipped")
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("import-skipped-scroll")
                    .max_height(160.0)
                    .show(ui, |ui| {
                        for s in skipped {
                            ui.label(format!("{} — {}", s.label, s.reason));
                        }
                    });
            });
    }

    /// The requests, one per line; a click opens the flow in History.
    fn import_rows(&mut self, ui: &mut egui::Ui, ops: &[pb::ImportOperation]) {
        let mut open = None;
        egui::ScrollArea::both()
            .id_salt("import-rows")
            .auto_shrink([false, false])
            .show_rows(ui, ROW_HEIGHT, ops.len(), |ui, range| {
                for o in &ops[range] {
                    let flow = o
                        .flow_id
                        .map(|f| format!("#{f:<6}"))
                        .unwrap_or_else(|| " ".repeat(7));
                    let status = o.status.map(|s| format!(" [{s}]")).unwrap_or_default();
                    let label = if o.operation.starts_with(&o.method) {
                        String::new()
                    } else {
                        format!("   {}", o.operation)
                    };
                    let text =
                        RichText::new(format!("{flow} {:<7} {}{status}{label}", o.method, o.url))
                            .monospace();
                    let r = ui.add(egui::Label::new(text).sense(egui::Sense::click()));
                    if let Some(id) = o.flow_id {
                        if r.clicked() {
                            open = Some(id);
                        }
                        r.on_hover_text("Open in History");
                    }
                }
            });
        if let Some(id) = open {
            self.view = View::History;
            self.select_flow(id);
            self.scroll_to_selected = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::history_filter;

    #[test]
    fn filters_for_imported_flows() {
        assert_eq!(history_filter(&[]), "");
        assert_eq!(history_filter(&[7]), "id=7");
        assert_eq!(history_filter(&[3, 4, 5]), "id>=3 AND id<=5");
        assert_eq!(history_filter(&[3, 9]), "id=3 OR id=9");
    }
}
