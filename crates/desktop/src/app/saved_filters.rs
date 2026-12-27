//! History's saved filters: the **Saved** menu beside the filter field. They
//! are the Logger's saved views (`logger.views`), so a filter saved here is
//! there too, and `#name` stands for it in any History filter, on the
//! command line and for agents.

use std::sync::mpsc::Receiver;

use egui::RichText;
use serde_json::{Value, json};

use super::{App, RED};
use crate::client::LoggerCall;

#[derive(Default)]
pub(super) struct SavedFilters {
    /// The project's views, as `GetLoggerViews` gave them.
    views: Vec<Value>,
    pending: Option<Receiver<Result<Value, String>>>,
    /// The menu was open in the frame before.
    open: bool,
    /// The name typed for the filter in use.
    name: String,
    /// The filter whose ✕ was clicked once.
    confirm: Option<String>,
    error: Option<String>,
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// A name as the daemon takes it (`[a-z][a-z0-9-]*`, at most 40), made from
/// what was typed: `My API errors` is saved as `my-api-errors`.
fn slug(typed: &str) -> String {
    let mut out = String::new();
    for c in typed.trim().chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_lowercase() || (c.is_ascii_digit() && !out.is_empty()) {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.truncate(40);
    out.trim_end_matches('-').to_string()
}

impl SavedFilters {
    /// Names and filters, those without a filter (all traffic) left out.
    fn list(&self) -> Vec<(String, String)> {
        self.views
            .iter()
            .map(|v| (text(&v["name"]), text(&v["query"]).trim()))
            .filter(|(_, q)| !q.is_empty())
            .map(|(n, q)| (n.to_string(), q.to_string()))
            .collect()
    }

    /// The change that saves `query` as `name`. A view of that name keeps
    /// its Logger columns.
    fn save_request(&self, name: &str, query: &str) -> Value {
        let old = self.views.iter().find(|v| text(&v["name"]) == name);
        let columns = old.map_or(json!([]), |v| v["columns"].clone());
        json!({"save": {"name": name, "query": query, "columns": columns}})
    }

    fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        let Ok(answer) = rx.try_recv() else { return };
        self.pending = None;
        match answer {
            Ok(v) => {
                self.views = v["views"].as_array().cloned().unwrap_or_default();
                self.error = None;
            }
            Err(e) => self.error = Some(e),
        }
    }
}

impl App {
    fn saved_filters_call(&mut self, call: LoggerCall, req: Value) {
        self.saved_filters.pending = Some(self.backend.logger_json(call, req));
    }

    /// The **Saved** menu. Returns the filter to use, when one was picked.
    pub(super) fn saved_filters_menu(&mut self, ui: &mut egui::Ui) -> Option<String> {
        self.saved_filters.poll();
        // What is in use: the text typed and the filter settings.
        let settings = self.config.history_filter.query().unwrap_or_default();
        let in_use = crate::history_filter::combine(&self.filter_input, &settings);
        let mut picked = None;
        let mut change = None;
        let s = &mut self.saved_filters;
        let menu = egui::containers::menu::MenuButton::new("Saved ▾")
            .config(
                egui::containers::menu::MenuConfig::new()
                    .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside),
            )
            .ui(ui, |ui| {
                ui.set_max_width(crate::panes::z(460.0));
                let list = s.list();
                if list.is_empty() {
                    ui.weak(if s.pending.is_some() {
                        "Reading…"
                    } else {
                        "No saved filters yet"
                    });
                }
                egui::ScrollArea::vertical()
                    .max_height(crate::panes::z(320.0))
                    .show(ui, |ui| {
                        for (name, query) in &list {
                            ui.horizontal(|ui| {
                                let sure = s.confirm.as_deref() == Some(name);
                                let del = ui
                                    .small_button(if sure { "Delete?" } else { "✕" })
                                    .on_hover_text(
                                        "Delete this saved filter, also from the Logger",
                                    );
                                if del.clicked() {
                                    if sure {
                                        change = Some(json!({"delete": name}));
                                        s.confirm = None;
                                    } else {
                                        s.confirm = Some(name.clone());
                                    }
                                }
                                let row = ui
                                    .selectable_label(*query == in_use, name)
                                    .on_hover_text(format!(
                                        "{query}\n\nIn a filter of your own, #{name} stands for it."
                                    ));
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(query).weak().font(crate::fonts::code(12.0)),
                                    )
                                    .truncate(),
                                );
                                if row.clicked() {
                                    picked = Some(query.clone());
                                    ui.close();
                                }
                            });
                        }
                    });
                ui.separator();
                let name = slug(&s.name);
                let known = s.views.iter().any(|v| text(&v["name"]) == name);
                ui.horizontal(|ui| {
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut s.name)
                            .hint_text("Name for the filter in use")
                            .desired_width(crate::panes::z(220.0)),
                    );
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let ready = !name.is_empty() && !in_use.is_empty() && s.pending.is_none();
                    let b = ui
                        .add_enabled(
                            ready,
                            egui::Button::new(if known { "Replace" } else { "Save" }),
                        )
                        .on_hover_text(format!("Save as {name}:\n{in_use}"))
                        .on_disabled_hover_text(if in_use.is_empty() {
                            "There is no filter in use to save"
                        } else {
                            "Type a name, starting with a letter"
                        });
                    if b.clicked() || (enter && ready) {
                        change = Some(s.save_request(&name, &in_use));
                        s.name.clear();
                    }
                });
                if let Some(e) = &s.error {
                    ui.colored_label(RED, e);
                }
            });
        menu.0
            .on_hover_text("Filters saved under a name, for this project");
        let open = menu.1.is_some();
        let opened = open && !self.saved_filters.open;
        self.saved_filters.open = open;
        if let Some(change) = change {
            self.saved_filters_call(LoggerCall::SetView, change);
            // The Logger reads its views again when it is shown.
            self.logger.table.views_changed();
        } else if opened {
            self.saved_filters.confirm = None;
            self.saved_filters.error = None;
            self.saved_filters_call(LoggerCall::Views, json!({}));
        }
        picked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_name_becomes_one_a_filter_can_use() {
        assert_eq!(slug(" My API errors! "), "my-api-errors");
        assert_eq!(slug("5xx only"), "xx-only");
        assert_eq!(slug("a__b--c"), "a-b-c");
        assert_eq!(slug("…"), "");
        assert_eq!(slug(&"a".repeat(60)).len(), 40);
    }

    #[test]
    fn saving_over_a_view_keeps_its_columns() {
        let s = SavedFilters {
            views: vec![
                json!({"name": "traffic", "query": "", "columns": []}),
                json!({"name": "errors", "query": "status>=500", "columns": ["id", "url"]}),
            ],
            ..Default::default()
        };
        assert_eq!(
            s.list(),
            [("errors".to_string(), "status>=500".to_string())]
        );
        let r = s.save_request("errors", "status=500");
        assert_eq!(r["save"]["columns"], json!(["id", "url"]));
        assert_eq!(r["save"]["query"], "status=500");
        assert_eq!(s.save_request("new", "x")["save"]["columns"], json!([]));
    }
}
