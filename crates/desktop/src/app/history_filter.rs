//! The filter settings window of History and the Site map (the funnel beside
//! their filter fields). The settings and the query they make are in
//! `crate::history_filter`.

use egui::RichText;

use super::{AMBER, App, RED};
use crate::history_filter::{HistoryFilter, METHODS, Mime, SITE_MAP_CONTENT, STATUS, Target};

/// The window's draft: nothing changes History until Apply.
pub(super) struct FilterDialog {
    target: Target,
    draft: HistoryFilter,
    in_scope: bool,
    /// What was in force when the window opened (Revert changes).
    opened: (HistoryFilter, bool),
}

impl App {
    /// The settings in force for `target`, with its "in scope only" switch.
    fn filter_settings(&self, target: Target) -> (HistoryFilter, bool) {
        match target {
            Target::History => (
                self.config.history_filter.clone(),
                self.config.hide_out_of_scope,
            ),
            Target::SiteMap => (
                self.config.sitemap_filter.clone(),
                self.config.sitemap_in_scope_only,
            ),
        }
    }

    pub(super) fn open_filter(&mut self, target: Target) {
        let now = self.filter_settings(target);
        self.filter_dialog = Some(FilterDialog {
            target,
            draft: now.0.clone(),
            in_scope: now.1,
            opened: now,
        });
    }

    /// The funnel button beside a filter field, lit while the settings
    /// narrow the list.
    pub(super) fn filter_button(&mut self, ui: &mut egui::Ui, target: Target) {
        let settings = self.filter_settings(target).0;
        let q = settings.query_for(target).unwrap_or_default();
        let active = !q.is_empty();
        let hover = if active {
            format!("Filter settings (in force):\n{q}")
        } else {
            "Filter settings: media types, status codes, methods, extensions…".to_string()
        };
        let side = ui.spacing().interact_size.y;
        let r = ui
            .add(
                egui::Button::new("")
                    .selected(active)
                    .min_size(egui::vec2(side, side)),
            )
            .on_hover_text(hover);
        let color = if active {
            AMBER
        } else {
            ui.style().interact(&r).fg_stroke.color
        };
        funnel(ui.painter(), r.rect, color);
        if r.clicked() {
            self.open_filter(target);
        }
    }

    fn apply_filter_settings(&mut self, target: Target, f: HistoryFilter, in_scope: bool) {
        match target {
            Target::History => {
                self.config.history_filter = f;
                self.config.hide_out_of_scope = in_scope;
                self.save_config();
                self.apply_filter();
            }
            Target::SiteMap => {
                self.config.sitemap_filter = f;
                self.config.sitemap_in_scope_only = in_scope;
                self.save_config();
                self.sitemap_apply();
            }
        }
    }

    pub(super) fn filter_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.filter_dialog.take() else {
            return;
        };
        let mut open = true;
        let mut close = false;
        let mut apply = false;
        let mut convert = false;
        let query = d.draft.query_for(d.target);
        let site_map = d.target == Target::SiteMap;
        let title = match d.target {
            Target::History => "History filter",
            Target::SiteMap => "Site map filter",
        };
        egui::Window::new(title)
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(crate::panes::z(860.0))
            .show(ctx, |ui| {
                let group =
                    |ui: &mut egui::Ui, title: &str, body: &mut dyn FnMut(&mut egui::Ui)| {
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
                            .on_hover_text(
                                "Hide what is out of scope (also the toolbar's Hide out of scope)",
                            );
                        ui.checkbox(
                            &mut d.draft.with_response_only,
                            "Hide items without responses",
                        );
                        ui.add_enabled(
                            !site_map || d.draft.parameterized_only,
                            egui::Checkbox::new(
                                &mut d.draft.parameterized_only,
                                "Show only parameterized requests",
                            ),
                        )
                        .on_hover_text("A query string, or a form, multipart or JSON body")
                        .on_disabled_hover_text(SITE_MAP_CONTENT);
                        ui.checkbox(&mut d.draft.proxy_only, "Show only proxy traffic")
                            .on_hover_text(
                                "Hide requests sent by Replay, the scanners, jobs and agents",
                            );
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
                        if site_map && d.draft.search.trim().is_empty() {
                            ui.disable();
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut d.draft.search)
                                .desired_width(crate::panes::z(220.0))
                                .hint_text("in requests and responses"),
                        )
                        .on_disabled_hover_text(SITE_MAP_CONTENT);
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
                        .on_hover_text(
                            "The target's port: one, a list or a range, like 443,8000-8100",
                        );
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
                    if ui
                        .button("Hide all")
                        .on_hover_text("Untick every MIME type, status code and method")
                        .clicked()
                    {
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
                            .add_enabled(
                                ok,
                                egui::Button::new(RichText::new("Apply & close").strong()),
                            )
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
            let field = match d.target {
                Target::History => &mut self.filter_input,
                Target::SiteMap => &mut self.sitemap.filter,
            };
            *field = crate::history_filter::combine(field.trim(), q);
            let mut reset = d.draft.clone();
            reset.show_all();
            d.draft = reset.clone();
            d.opened = (reset.clone(), d.in_scope);
            self.apply_filter_settings(d.target, reset, d.in_scope);
        } else if apply {
            self.apply_filter_settings(d.target, d.draft.clone(), d.in_scope);
            d.opened = (d.draft.clone(), d.in_scope);
        }
        if open && !close {
            self.filter_dialog = Some(d);
        }
    }
}

/// A funnel outline in `rect` (egui's fonts have no funnel glyph).
fn funnel(painter: &egui::Painter, rect: egui::Rect, color: egui::Color32) {
    let r = rect.shrink(rect.height() * 0.22);
    let (l, t, w, h) = (r.left(), r.top(), r.width(), r.height());
    let cx = r.center().x;
    let neck = w * 0.13;
    let mid = t + h * 0.45;
    let points = vec![
        egui::pos2(l, t),
        egui::pos2(l + w, t),
        egui::pos2(cx + neck, mid),
        egui::pos2(cx + neck, t + h * 0.85),
        egui::pos2(cx - neck, t + h),
        egui::pos2(cx - neck, mid),
    ];
    painter.add(egui::Shape::closed_line(
        points,
        egui::Stroke::new(1.4, color),
    ));
}
