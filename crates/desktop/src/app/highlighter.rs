//! The Highlighter view (module `highlighter`): the rules that colour flows
//! in History and keep the values they match, edited as a list and saved
//! together, a test of one rule on a stored flow, and the values the rules
//! found across the project. The daemon checks and runs the rules; this
//! view only edits and shows them.

use eframe::egui::{self, Color32, RichText};
use oxytalon_api::pb;

use super::organizer::{HIGHLIGHTS, highlight_color, swatch};
use super::{AMBER, App, View};
use crate::client::Reply;

/// The parts a rule can read, as the daemon names them.
const PARTS: [&str; 9] = [
    "any",
    "head",
    "body",
    "request",
    "request.head",
    "request.body",
    "response",
    "response.head",
    "response.body",
];

#[derive(Default)]
pub struct HighlightUi {
    loaded: bool,
    /// The rules being edited.
    rules: Vec<pb::HighlightRule>,
    /// The rules as the daemon has them.
    saved: Vec<pb::HighlightRule>,
    defaults: Vec<pb::HighlightRule>,
    /// `saved` are the built-in defaults.
    is_default: bool,
    selected: Option<usize>,
    /// The flow to test the selected rule on.
    test_flow: String,
    test: Option<pb::TestHighlightRulesReply>,
    /// Values found, for the filters below.
    values: Vec<pb::ExtractValue>,
    values_loaded: bool,
    rule_filter: String,
    group_filter: String,
    host_filter: String,
    contains: String,
    /// A rescan is running.
    applying: bool,
}

/// The rules differ from what the daemon has.
pub(crate) fn dirty(rules: &[pb::HighlightRule], saved: &[pb::HighlightRule]) -> bool {
    rules != saved
}

/// An id no rule has yet: `rule-1`, `rule-2`...
pub(crate) fn new_rule_id(rules: &[pb::HighlightRule]) -> String {
    (1..)
        .map(|n| format!("rule-{n}"))
        .find(|id| !rules.iter().any(|r| &r.id == id))
        .expect("an unused id")
}

/// The History filter for flows a rule matched.
pub(crate) fn history_filter(rule: &str) -> String {
    format!("extract~\",{rule},\"")
}

/// The groups the rules use, sorted, each once.
pub(crate) fn groups(rules: &[pb::HighlightRule]) -> Vec<String> {
    let mut g: Vec<String> = rules
        .iter()
        .map(|r| r.group.clone())
        .filter(|g| !g.is_empty())
        .collect();
    g.sort_by_key(|a| a.to_lowercase());
    g.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    g
}

/// At most `n` characters, one line, with an ellipsis when cut.
fn cut(s: &str, n: usize) -> String {
    let mut out: String = s
        .chars()
        .take(n)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if s.chars().count() > n {
        out.push('…');
    }
    out
}

fn color_of(r: &pb::HighlightRule) -> Option<Color32> {
    r.color.as_deref().and_then(highlight_color)
}

impl HighlightUi {
    fn values_request(&self) -> pb::ListExtractsRequest {
        let opt = |s: &str| (!s.trim().is_empty()).then(|| s.trim().to_string());
        pb::ListExtractsRequest {
            flow_id: None,
            rules: opt(&self.rule_filter).into_iter().collect(),
            group: opt(&self.group_filter),
            host: opt(&self.host_filter),
            contains: opt(&self.contains),
            limit: 2000,
        }
    }
}

impl HighlightUi {
    pub(super) fn unsaved(&self) -> bool {
        dirty(&self.rules, &self.saved)
    }

    pub(super) fn drop_edits(&mut self) {
        self.rules = self.saved.clone();
    }
}

impl App {
    fn reload_highlighter(&mut self) {
        self.highlight.loaded = true;
        self.backend.highlight_rules();
        self.reload_values();
    }

    fn reload_values(&mut self) {
        self.highlight.values_loaded = true;
        self.backend.list_extracts(self.highlight.values_request());
    }

    pub(super) fn highlight_reply(&mut self, r: Reply) {
        match r {
            Reply::HighlightRules(r) => {
                let h = &mut self.highlight;
                // Keep edits in progress when the rules come back from a
                // save (they are the same) or from another client.
                let editing = dirty(&h.rules, &h.saved);
                h.saved = r.rules.clone();
                h.defaults = r.default_rules;
                h.is_default = r.defaults;
                if !editing || h.rules == r.rules {
                    h.rules = r.rules;
                }
                if h.selected.is_some_and(|i| i >= h.rules.len()) {
                    h.selected = None;
                }
            }
            Reply::HighlightTest(t) => self.highlight.test = Some(*t),
            Reply::Extracts(None, v) => self.highlight.values = v,
            Reply::Extracts(Some(flow), v) => {
                if Some(flow) == self.selected_flow {
                    self.flow_view.set_extracted(flow, &v);
                }
            }
            Reply::HighlightApplied(done, new) => {
                self.highlight.applying = false;
                self.log.info(format!(
                    "the Highlighter's rules ran over {done} stored flows ({new} new findings)"
                ));
                self.reload_values();
                self.apply_filter();
            }
            _ => {}
        }
    }

    /// Something changed the rules elsewhere: read them again if shown.
    pub(super) fn highlight_rules_changed(&mut self) {
        if self.highlight.loaded {
            self.backend.highlight_rules();
        }
    }

    pub(super) fn highlighter_view(&mut self, ui: &mut egui::Ui) {
        if !self.highlight.loaded && self.backend.is_connected() {
            self.reload_highlighter();
        }
        let is_dirty = dirty(&self.highlight.rules, &self.highlight.saved);
        ui.horizontal(|ui| {
            ui.heading("Highlighter");
            if ui.button("Refresh").clicked() {
                self.reload_highlighter();
            }
            ui.separator();
            if ui
                .add_enabled(is_dirty, egui::Button::new("Save rules"))
                .on_hover_text("Check and save the rules; they apply to flows scanned from now on")
                .clicked()
            {
                self.backend
                    .set_highlight_rules(self.highlight.rules.clone());
            }
            if ui
                .add_enabled(is_dirty, egui::Button::new("Revert"))
                .on_hover_text("Forget the changes not saved")
                .clicked()
            {
                self.highlight.rules = self.highlight.saved.clone();
                self.highlight.selected = None;
            }
            if ui
                .button("Defaults")
                .on_hover_text("Put the built-in rules in the editor (Save to keep them)")
                .clicked()
            {
                self.highlight.rules = self.highlight.defaults.clone();
                self.highlight.selected = None;
            }
            ui.separator();
            let apply = ui
                .add_enabled(
                    !self.highlight.applying && !is_dirty,
                    egui::Button::new(if self.highlight.applying {
                        "Applying…"
                    } else {
                        "Apply to history"
                    }),
                )
                .on_hover_text(
                    "Run the saved rules over every stored flow again (a passive rescan; \
                     findings are not duplicated). Save first.",
                );
            if apply.clicked() {
                self.highlight.applying = true;
                self.backend.apply_highlight();
            }
            if is_dirty {
                ui.label(RichText::new("unsaved changes").color(AMBER));
            } else if self.highlight.is_default {
                ui.label(RichText::new("the built-in rules").weak());
            }
        });
        ui.label(
            RichText::new(
                "Regex rules run over every in-scope flow the passive scanner sees. A match \
                 colours the row in History (your own highlight wins) and keeps the values \
                 it matched. Bodies are matched decoded.",
            )
            .weak(),
        );
        ui.separator();
        crate::panes::Pane::left("highlight-rules")
            .resizable(true)
            .default_size(560.0)
            .min_size(320.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.rules_table(ui);
                ui.separator();
                self.rule_editor(ui);
            });
        self.values_board(ui);
    }

    fn rules_table(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Rules").strong());
            if ui.button("Add").clicked() {
                let id = new_rule_id(&self.highlight.rules);
                self.highlight.rules.push(pb::HighlightRule {
                    id,
                    part: "any".into(),
                    enabled: true,
                    ..Default::default()
                });
                self.highlight.selected = Some(self.highlight.rules.len() - 1);
                self.highlight.test = None;
            }
            let sel = self.highlight.selected;
            if ui
                .add_enabled(sel.is_some(), egui::Button::new("Remove"))
                .clicked()
                && let Some(i) = sel
            {
                self.highlight.rules.remove(i);
                self.highlight.selected = None;
            }
        });
        let mut list = ui.available_rect_before_wrap();
        list.set_height(
            ui.available_height()
                * if self.highlight.selected.is_some() {
                    0.45
                } else {
                    0.9
                },
        );
        let keys = crate::nav::ListNav::begin_in(
            ui,
            list,
            0..self.highlight.rules.len(),
            self.highlight.selected,
        );
        let mut select = keys.pick;
        let mut show = None;
        egui::ScrollArea::vertical()
            .id_salt("highlight-rules")
            // The whole pane when no rule is open, else room for the editor.
            .max_height(
                ui.available_height()
                    * if self.highlight.selected.is_some() {
                        0.45
                    } else {
                        0.9
                    },
            )
            .auto_shrink([false, true])
            .show(ui, |ui| {
                egui::Grid::new("highlight-rules-grid")
                    .num_columns(5)
                    .striped(true)
                    .spacing([crate::panes::z(10.0), crate::panes::z(2.0)])
                    .show(ui, |ui| {
                        for h in ["On", "", "Rule", "Group", "Part"] {
                            ui.label(RichText::new(h).strong().small());
                        }
                        ui.end_row();
                        for (i, r) in self.highlight.rules.iter_mut().enumerate() {
                            ui.checkbox(&mut r.enabled, "");
                            swatch(ui, color_of(r), false);
                            let label = if r.name.is_empty() { &r.id } else { &r.name };
                            let mut text = RichText::new(label);
                            if r.finding {
                                text = text.strong();
                            }
                            let resp = ui
                                .selectable_label(self.highlight.selected == Some(i), text)
                                .on_hover_text(format!("{}\n/{}/", r.id, r.regex));
                            keys.row(i, &resp);
                            if resp.clicked() {
                                select = Some(i);
                            }
                            resp.context_menu(|ui| {
                                if ui.button("Show matching flows in History").clicked() {
                                    show = Some(r.id.clone());
                                    ui.close();
                                }
                            });
                            ui.label(RichText::new(&r.group).small());
                            ui.label(
                                RichText::new(if r.part.is_empty() { "any" } else { &r.part })
                                    .small(),
                            );
                            ui.end_row();
                        }
                    });
            });
        if let Some(i) = select {
            self.highlight.selected = Some(i);
            self.highlight.test = None;
        }
        if let Some(id) = show {
            self.filter_input = history_filter(&id);
            self.apply_filter();
            self.view = View::History;
        }
    }

    fn rule_editor(&mut self, ui: &mut egui::Ui) {
        let Some(i) = self.highlight.selected else {
            ui.label(RichText::new("Select a rule to edit it, or Add one.").weak());
            return;
        };
        if self.highlight.test_flow.is_empty()
            && let Some(f) = self.selected_flow
        {
            self.highlight.test_flow = f.to_string();
        }
        let mut test = None;
        let h = &mut self.highlight;
        let Some(r) = h.rules.get_mut(i) else {
            return;
        };
        egui::ScrollArea::vertical()
            .id_salt("highlight-editor")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("highlight-editor-grid")
                    .num_columns(2)
                    .spacing([crate::panes::z(8.0), crate::panes::z(4.0)])
                    .show(ui, |ui| {
                        ui.label("Id");
                        ui.add(egui::TextEdit::singleline(&mut r.id).desired_width(crate::panes::z(220.0)))
                            .on_hover_text("Lower-case letters, digits and '-'; used in findings and the query language");
                        ui.end_row();
                        ui.label("Name");
                        ui.add(egui::TextEdit::singleline(&mut r.name).desired_width(crate::panes::z(300.0)));
                        ui.end_row();
                        ui.label("Group");
                        ui.add(
                            egui::TextEdit::singleline(&mut r.group)
                                .desired_width(crate::panes::z(220.0))
                                .hint_text("Sensitive, Endpoint…"),
                        );
                        ui.end_row();
                        ui.label("Part");
                        let part = if r.part.is_empty() { "any".to_string() } else { r.part.clone() };
                        egui::ComboBox::from_id_salt("highlight-part")
                            .selected_text(part)
                            .show_ui(ui, |ui| {
                                for p in PARTS {
                                    ui.selectable_value(&mut r.part, p.to_string(), p);
                                }
                            });
                        ui.end_row();
                        ui.label("Regex");
                        ui.add(
                            egui::TextEdit::multiline(&mut r.regex)
                                .code_editor()
                                .desired_rows(3)
                                .desired_width(f32::INFINITY)
                                .hint_text(r"(?i)api[_-]?key=(\w+)"),
                        )
                        .on_hover_text("A Rust regex over bytes. (?i) folds case; (?-u) makes \\w, \\b and . work on bytes");
                        ui.end_row();
                        ui.label("Capture group");
                        ui.add(egui::DragValue::new(&mut r.capture).range(0..=99))
                            .on_hover_text("The group kept as the value; 0 is the whole match");
                        ui.end_row();
                        ui.label("Colour");
                        ui.horizontal(|ui| {
                            if swatch(ui, None, r.color.is_none())
                                .on_hover_text("None: extract only")
                                .clicked()
                            {
                                r.color = None;
                            }
                            for c in HIGHLIGHTS {
                                if swatch(ui, highlight_color(c), r.color.as_deref() == Some(c))
                                    .on_hover_text(c)
                                    .clicked()
                                {
                                    r.color = Some(c.to_string());
                                }
                            }
                        });
                        ui.end_row();
                        ui.label("Only flows");
                        let mut when = r.when.clone().unwrap_or_default();
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut when)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("a flow query, e.g. host~api. (empty: all)"),
                            )
                            .changed()
                        {
                            r.when = (!when.trim().is_empty()).then_some(when);
                        }
                        ui.end_row();
                        ui.label("");
                        ui.checkbox(&mut r.finding, "Raise an informational finding where it matches");
                        ui.end_row();
                    });
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Test on flow");
                    ui.add(egui::TextEdit::singleline(&mut h.test_flow).desired_width(crate::panes::z(70.0)));
                    if ui
                        .button("Test")
                        .on_hover_text("Run this rule (as edited, not saved) on the stored flow")
                        .clicked()
                        && let Ok(f) = h.test_flow.trim().parse::<i64>()
                    {
                        let mut rule = r.clone();
                        rule.enabled = true;
                        test = Some((rule, f));
                    }
                });
                if let Some(t) = &h.test {
                    if t.rules.is_empty() {
                        ui.label(RichText::new("No match in that flow.").weak());
                    } else {
                        for hit in &t.hits {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&hit.part).weak().small());
                                if ui
                                    .add(egui::Label::new(RichText::new(&hit.value).monospace()).truncate().sense(egui::Sense::click()))
                                    .on_hover_text("Click to copy")
                                    .clicked()
                                {
                                    ui.ctx().copy_text(hit.value.clone());
                                }
                            });
                        }
                        if t.dropped > 0 {
                            ui.label(RichText::new(format!("{} more values", t.dropped)).weak());
                        }
                    }
                }
            });
        if let Some((rule, flow)) = test {
            self.backend.test_highlight_rules(vec![rule], flow);
        }
    }

    fn values_board(&mut self, ui: &mut egui::Ui) {
        if !self.highlight.values_loaded && self.backend.is_connected() {
            self.reload_values();
        }
        let mut refresh = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Values found").strong());
            ui.separator();
            ui.label("Rule");
            let rules: Vec<(String, String)> = self
                .highlight
                .saved
                .iter()
                .map(|r| {
                    (
                        r.id.clone(),
                        if r.name.is_empty() {
                            r.id.clone()
                        } else {
                            r.name.clone()
                        },
                    )
                })
                .collect();
            let shown = rules
                .iter()
                .find(|(id, _)| *id == self.highlight.rule_filter)
                .map(|(_, n)| n.clone())
                .unwrap_or_else(|| "any".into());
            egui::ComboBox::from_id_salt("highlight-rule-filter")
                .selected_text(shown)
                .show_ui(ui, |ui| {
                    refresh |= ui
                        .selectable_value(&mut self.highlight.rule_filter, String::new(), "any")
                        .changed();
                    for (id, name) in &rules {
                        refresh |= ui
                            .selectable_value(&mut self.highlight.rule_filter, id.clone(), name)
                            .changed();
                    }
                });
            ui.label("Group");
            let groups = groups(&self.highlight.saved);
            egui::ComboBox::from_id_salt("highlight-group-filter")
                .selected_text(if self.highlight.group_filter.is_empty() {
                    "any".to_string()
                } else {
                    self.highlight.group_filter.clone()
                })
                .show_ui(ui, |ui| {
                    refresh |= ui
                        .selectable_value(&mut self.highlight.group_filter, String::new(), "any")
                        .changed();
                    for g in &groups {
                        refresh |= ui
                            .selectable_value(&mut self.highlight.group_filter, g.clone(), g)
                            .changed();
                    }
                });
            ui.label("Host");
            refresh |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.highlight.host_filter)
                        .desired_width(crate::panes::z(130.0))
                        .hint_text("any"),
                )
                .lost_focus();
            ui.label("Contains");
            refresh |= ui
                .add(
                    egui::TextEdit::singleline(&mut self.highlight.contains)
                        .desired_width(crate::panes::z(130.0)),
                )
                .lost_focus();
            if ui.button("Search").clicked() {
                refresh = true;
            }
            if ui
                .add_enabled(
                    !self.highlight.values.is_empty(),
                    egui::Button::new("Copy values"),
                )
                .on_hover_text("Every value listed, one per line")
                .clicked()
            {
                let text: Vec<&str> = self
                    .highlight
                    .values
                    .iter()
                    .map(|v| v.value.as_str())
                    .collect();
                ui.ctx().copy_text(text.join("\n"));
            }
        });
        if refresh {
            self.reload_values();
        }
        if self.highlight.values.is_empty() {
            ui.label(RichText::new("No values found yet.").weak());
            return;
        }
        let names: std::collections::HashMap<String, (String, Option<Color32>)> = self
            .highlight
            .saved
            .iter()
            .map(|r| {
                (
                    r.id.clone(),
                    (
                        if r.name.is_empty() {
                            r.id.clone()
                        } else {
                            r.name.clone()
                        },
                        color_of(r),
                    ),
                )
            })
            .collect();
        let mut show: Option<i64> = None;
        let mut filter: Option<String> = None;
        egui::ScrollArea::both()
            .id_salt("highlight-values")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("highlight-values-grid")
                    .num_columns(5)
                    .striped(true)
                    .spacing([crate::panes::z(12.0), crate::panes::z(2.0)])
                    .show(ui, |ui| {
                        for h in ["Rule", "Value", "Flows", "Hosts", "Last flow"] {
                            ui.label(RichText::new(h).strong().small());
                        }
                        ui.end_row();
                        for v in &self.highlight.values {
                            let (name, color) = names
                                .get(&v.rule)
                                .cloned()
                                .unwrap_or_else(|| (v.rule.clone(), None));
                            ui.horizontal(|ui| {
                                swatch(ui, color, false);
                                ui.label(RichText::new(name).small());
                            });
                            let resp = ui
                                .add(
                                    egui::Label::new(RichText::new(cut(&v.value, 120)).monospace())
                                        .sense(egui::Sense::click()),
                                )
                                .on_hover_text(format!("{}\n({}) click to copy", v.value, v.part));
                            if resp.clicked() {
                                ui.ctx().copy_text(v.value.clone());
                            }
                            resp.context_menu(|ui| {
                                if ui.button("Copy").clicked() {
                                    ui.ctx().copy_text(v.value.clone());
                                    ui.close();
                                }
                                if ui.button("Show the newest flow").clicked() {
                                    show = Some(v.last_flow);
                                    ui.close();
                                }
                                if ui.button("Show the rule's flows in History").clicked() {
                                    filter = Some(history_filter(&v.rule));
                                    ui.close();
                                }
                            });
                            ui.label(RichText::new(v.flows.to_string()).small());
                            ui.label(RichText::new(v.hosts.join(", ")).small());
                            if ui.link(format!("#{}", v.last_flow)).clicked() {
                                show = Some(v.last_flow);
                            }
                            ui.end_row();
                        }
                    });
            });
        if let Some(id) = show {
            self.filter_input = format!("id={id}");
            self.apply_filter();
            self.view = View::History;
        }
        if let Some(f) = filter {
            self.filter_input = f;
            self.apply_filter();
            self.view = View::History;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, group: &str) -> pb::HighlightRule {
        pb::HighlightRule {
            id: id.into(),
            group: group.into(),
            regex: "x".into(),
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn new_ids_are_unused() {
        let rules = vec![rule("rule-1", ""), rule("rule-3", "")];
        assert_eq!(new_rule_id(&rules), "rule-2");
        assert_eq!(new_rule_id(&[]), "rule-1");
    }

    #[test]
    fn groups_are_listed_once_whatever_the_case() {
        let rules = vec![
            rule("a", "Sensitive"),
            rule("b", "sensitive"),
            rule("c", ""),
            rule("d", "Endpoint"),
        ];
        assert_eq!(groups(&rules), ["Endpoint", "Sensitive"]);
    }

    #[test]
    fn the_history_filter_names_one_rule() {
        assert_eq!(history_filter("jwt"), r#"extract~",jwt,""#);
        assert!(oxytalon_store_query_ok(&history_filter("aws-access-key")));
    }

    /// The filter parses as the daemon's query language would take it: a
    /// field, `~`, a quoted value.
    fn oxytalon_store_query_ok(q: &str) -> bool {
        q.starts_with("extract~\"") && q.ends_with('"') && q.matches('"').count() == 2
    }

    #[test]
    fn edits_make_the_rules_dirty() {
        let saved = vec![rule("a", "")];
        let mut rules = saved.clone();
        assert!(!dirty(&rules, &saved));
        rules[0].enabled = false;
        assert!(dirty(&rules, &saved));
    }
}
