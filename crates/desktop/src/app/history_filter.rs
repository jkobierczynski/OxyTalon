//! History's filter settings window (the ⚙ beside the filter field). The
//! settings and the query they make are in `crate::history_filter`.

use egui::RichText;

use super::{AMBER, App, RED};
use crate::history_filter::{HistoryFilter, METHODS, Mime, STATUS};

/// The window's draft: nothing changes History until Apply.
pub(super) struct FilterDialog {
    draft: HistoryFilter,
    in_scope: bool,
    /// What was in force when the window opened (Revert changes).
    opened: (HistoryFilter, bool),
}

impl App {
    pub(super) fn open_history_filter(&mut self) {
        let now = (
            self.config.history_filter.clone(),
            self.config.hide_out_of_scope,
        );
        self.filter_dialog = Some(FilterDialog {
            draft: now.0.clone(),
            in_scope: now.1,
            opened: now,
        });
    }

    /// The ⚙ button beside History's filter field, lit while the settings
    /// narrow the list.
    pub(super) fn history_filter_button(&mut self, ui: &mut egui::Ui) {
        let q = self.config.history_filter.query().unwrap_or_default();
        let active = !q.is_empty();
        let text = if active {
            RichText::new("⚙").color(AMBER)
        } else {
            RichText::new("⚙")
        };
        let hover = if active {
            format!("Filter settings (in force):\n{q}")
        } else {
            "Filter settings: media types, status codes, search, extensions…".to_string()
        };
        if ui
            .add(egui::Button::new(text).selected(active))
            .on_hover_text(hover)
            .clicked()
        {
            self.open_history_filter();
        }
    }

    fn apply_history_filter(&mut self, f: HistoryFilter, in_scope: bool) {
        self.config.history_filter = f;
        self.config.hide_out_of_scope = in_scope;
        self.save_config();
        self.apply_filter();
    }

    pub(super) fn history_filter_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.filter_dialog.take() else {
            return;
        };
        let mut open = true;
        let mut close = false;
        let mut apply = false;
        let mut convert = false;
        let query = d.draft.query();
        egui::Window::new("History filter")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(crate::panes::z(860.0))
            .show(ctx, |ui| {
                let group = |ui: &mut egui::Ui, title: &str, body: &mut dyn FnMut(&mut egui::Ui)| {
                    ui.group(|ui| {
                        ui.set_min_height(crate::panes::z(118.0));
                        ui.vertical(|ui| {
                            ui.label(RichText::new(title).strong());
                            body(ui);
                        });
                    });
                };
                ui.horizontal_top(|ui| {
                    group(ui, "Filter by request type", &mut |ui| {
                        ui.checkbox(&mut d.in_scope, "Show only in-scope items")
                            .on_hover_text("Hide requests scope refused (also the toolbar's Hide out of scope)");
                        ui.checkbox(&mut d.draft.with_response_only, "Hide items without responses");
                        ui.checkbox(&mut d.draft.parameterized_only, "Show only parameterized requests")
                            .on_hover_text("A query string, or a form, multipart or JSON body");
                        ui.checkbox(&mut d.draft.proxy_only, "Show only proxy traffic")
                            .on_hover_text("Hide requests sent by Replay, the scanners, jobs and agents");
                    });
                    group(ui, "Filter by MIME type", &mut |ui| {
                        egui::Grid::new("hf-mime").num_columns(2).show(ui, |ui| {
                            for (i, m) in Mime::ALL.iter().enumerate() {
                                ui.checkbox(&mut d.draft.mime[i], m.label())
                                    .on_hover_text(m.hint());
                                if i % 2 == 1 {
                                    ui.end_row();
                                }
                            }
                        });
                    });
                    group(ui, "Filter by status code", &mut |ui| {
                        for (i, (class, name, _)) in STATUS.iter().enumerate() {
                            ui.checkbox(&mut d.draft.status[i], format!("{class}  [{name}]"));
                        }
                    });
                    group(ui, "Filter by method", &mut |ui| {
                        // Down the first column, then the second, as Burp shows them.
                        egui::Grid::new("hf-method").num_columns(2).show(ui, |ui| {
                            for row in 0..4 {
                                for i in [row, row + 4] {
                                    let label = METHODS.get(i).copied().unwrap_or("Other");
                                    let b = ui.checkbox(&mut d.draft.methods[i], label);
                                    if i == METHODS.len() {
                                        b.on_hover_text("Any method not listed here");
                                    }
                                }
                                ui.end_row();
                            }
                        });
                    });
                });
                ui.horizontal_top(|ui| {
                    group(ui, "Filter by search term", &mut |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut d.draft.search)
                                .desired_width(crate::panes::z(220.0))
                                .hint_text("in requests and responses"),
                        );
                        ui.checkbox(&mut d.draft.regex, "Regex");
                        ui.horizontal(|ui| {
                            ui.checkbox(&mut d.draft.case_sensitive, "Case sensitive");
                            ui.checkbox(&mut d.draft.negative, "Negative search")
                                .on_hover_text("Hide the items that match");
                        });
                    });
                    group(ui, "Filter by file extension", &mut |ui| {
                        egui::Grid::new("hf-ext").num_columns(2).show(ui, |ui| {
                            ui.checkbox(&mut d.draft.show_only_ext_on, "Show only:");
                            ui.add_enabled(
                                d.draft.show_only_ext_on,
                                egui::TextEdit::singleline(&mut d.draft.show_only_ext)
                                    .desired_width(crate::panes::z(200.0)),
                            );
                            ui.end_row();
                            ui.checkbox(&mut d.draft.hide_ext_on, "Hide:");
                            ui.add_enabled(
                                d.draft.hide_ext_on,
                                egui::TextEdit::singleline(&mut d.draft.hide_ext)
                                    .desired_width(crate::panes::z(200.0)),
                            );
                            ui.end_row();
                        });
                    });
                    group(ui, "Filter by annotation", &mut |ui| {
                        ui.checkbox(&mut d.draft.notes_only, "Show only items with notes");
                        ui.checkbox(&mut d.draft.highlighted_only, "Show only highlighted items")
                            .on_hover_text("Highlighted by you or by a Highlighter rule");
                    });
                    group(ui, "Filter by port", &mut |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Port");
                            ui.add(
                                egui::TextEdit::singleline(&mut d.draft.ports)
                                    .desired_width(crate::panes::z(110.0))
                                    .hint_text("443"),
                            );
                        })
                        .response
                        .on_hover_text("The target's port: one, a list or a range, like 443,8000-8100");
                    });
                });
                ui.add_space(crate::panes::z(4.0));
                match &query {
                    Ok(q) if q.is_empty() => {
                        ui.weak("These settings hide nothing.");
                    }
                    Ok(q) => {
                        ui.horizontal(|ui| {
                            ui.label("Query:");
                            let mut shown = q.as_str();
                            ui.add(
                                egui::TextEdit::multiline(&mut shown)
                                    .font(crate::fonts::code(12.0))
                                    .desired_rows(2)
                                    .desired_width(f32::INFINITY),
                            );
                        });
                    }
                    Err(e) => {
                        ui.colored_label(RED, e);
                    }
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("Show all").clicked() {
                        d.draft.show_all();
                        d.in_scope = false;
                    }
                    if ui.button("Hide all").on_hover_text("Untick every MIME type and status code").clicked() {
                        d.draft.hide_all();
                    }
                    if ui.button("Revert changes").clicked() {
                        d.draft = d.opened.0.clone();
                        d.in_scope = d.opened.1;
                    }
                    ui.separator();
                    let can = query.as_ref().is_ok_and(|q| !q.is_empty());
                    if ui
                        .add_enabled(can, egui::Button::new("⇄ Convert to query"))
                        .on_hover_text(
                            "Move these settings into the filter field as a query you can edit \
                             by hand, and reset them (like Burp's Convert to script)",
                        )
                        .clicked()
                    {
                        convert = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let ok = query.is_ok();
                        if ui
                            .add_enabled(ok, egui::Button::new(RichText::new("Apply & close").strong()))
                            .clicked()
                        {
                            apply = true;
                            close = true;
                        }
                        if ui.add_enabled(ok, egui::Button::new("Apply")).clicked() {
                            apply = true;
                        }
                        if ui.button("Cancel").clicked() {
                            close = true;
                        }
                    });
                });
            });
        if convert && let Ok(q) = &query {
            self.filter_input = crate::history_filter::combine(&self.filter_input, q);
            let mut reset = d.draft.clone();
            reset.show_all();
            d.draft = reset.clone();
            d.opened = (reset.clone(), d.in_scope);
            self.apply_history_filter(reset, d.in_scope);
        } else if apply {
            self.apply_history_filter(d.draft.clone(), d.in_scope);
            d.opened = (d.draft.clone(), d.in_scope);
        }
        if open && !close {
            self.filter_dialog = Some(d);
        }
    }
}
