//! Keyboard shortcuts: running what a key is bound to, and the window that
//! shows and changes the keys. The actions and the rules are
//! `crate::keymap`. Most actions are Command Palette commands and run
//! through it, so a key does what the command does; the rest are here.
//!
//! Workflows are actions too (`workflow.<name>`). A key runs one on what is
//! selected in the view shown, as the "Run workflow" menu does: only a
//! person's key press starts it, and the daemon applies the workflow's
//! policy and scope as for any other run.

use egui::RichText;

use super::workflow_menu::{Pick, Target};
use super::{AMBER, App, ProxyPane, View, view_id};
use crate::keymap::{CONVERT, Capture, Chord, GROUP_WORKFLOWS, Keymap, VIEW, WORKFLOW};

/// A key asked for that other actions have.
struct Conflict {
    id: String,
    chord: Chord,
    with: Vec<String>,
}

#[derive(Default)]
pub(super) struct ShortcutsUi {
    open: bool,
    filter: String,
    changed_only: bool,
    /// The action whose new key is being pressed.
    waiting: Option<String>,
    /// Why the key pressed last can't be used.
    problem: Option<String>,
    conflict: Option<Conflict>,
    /// "Reset all" was clicked once.
    reset_armed: bool,
}

/// One line of the window.
struct Row {
    id: String,
    title: String,
    group: &'static str,
    /// Where it works, when not everywhere.
    place: String,
    /// The action is not in this project.
    missing: bool,
}

/// What a click in the window asks for.
enum Ask {
    Wait(String),
    Set(String, Option<Chord>),
    TakeOver,
    Dismiss,
    ResetAll,
    Close,
}

impl ShortcutsUi {
    fn show(&mut self) {
        *self = ShortcutsUi {
            open: true,
            ..Default::default()
        };
    }

    /// A key was pressed for the action waiting for one: the change to make,
    /// when nothing stands in its way.
    fn pressed(&mut self, keys: &Keymap, got: Capture) -> Option<(String, Chord)> {
        let id = self.waiting.clone()?;
        let chord = match got {
            Capture::Cancelled => {
                self.waiting = None;
                self.problem = None;
                return None;
            }
            Capture::Pressed(c) => c,
        };
        if let Some(why) = chord.problem() {
            self.problem = Some(format!("{} can't be used: {why}.", chord.label()));
            return None;
        }
        self.waiting = None;
        self.problem = None;
        self.want(keys, id, chord)
    }

    /// Ask first when other actions have the key.
    fn want(&mut self, keys: &Keymap, id: String, chord: Chord) -> Option<(String, Chord)> {
        let with = keys.users(chord, &id);
        if with.is_empty() {
            return Some((id, chord));
        }
        self.conflict = Some(Conflict { id, chord, with });
        None
    }

    fn matches(&self, keys: &Keymap, row: &Row) -> bool {
        if self.changed_only && !keys.changed(&row.id) {
            return false;
        }
        let text = format!(
            "{} {} {} {}",
            row.title,
            row.group,
            row.place,
            keys.label(&row.id)
        )
        .to_lowercase();
        self.filter
            .to_lowercase()
            .split_whitespace()
            .all(|w| text.contains(w))
    }

    fn header(&mut self, ui: &mut egui::Ui, ask: &mut Option<Ask>) {
        ui.horizontal(|ui| {
            ui.heading("Keyboard shortcuts");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    *ask = Some(Ask::Close);
                }
                let text = if self.reset_armed {
                    "Reset every key?"
                } else {
                    "Reset all"
                };
                if ui
                    .button(text)
                    .on_hover_text(
                        "Back to the default keys; workflows and extension views lose theirs",
                    )
                    .clicked()
                {
                    if std::mem::replace(&mut self.reset_armed, true) {
                        *ask = Some(Ask::ResetAll);
                    }
                } else if self.reset_armed && ui.input(|i| i.pointer.any_click()) {
                    self.reset_armed = false;
                }
            });
        });
        ui.label(
            RichText::new(
                "Click a key to change it, then press the new one. The keys that move through \
                 lists, Esc, and copy, paste and undo in text fields are fixed.",
            )
            .weak(),
        );
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .desired_width(320.0)
                    .hint_text("Find by name or key"),
            );
            ui.checkbox(&mut self.changed_only, "Only changed");
        });
        ui.separator();
    }

    fn row(&self, ui: &mut egui::Ui, names: f32, keys: &Keymap, row: &Row, ask: &mut Option<Ask>) {
        let title = if row.missing {
            RichText::new(&row.title).weak()
        } else {
            RichText::new(&row.title)
        };
        ui.horizontal(|ui| {
            // What the buttons leave, so every group's keys line up.
            ui.set_min_width(names);
            ui.label(title);
            if !row.place.is_empty() {
                ui.label(RichText::new(&row.place).weak().small());
            }
        });
        let waiting = self.waiting.as_deref() == Some(row.id.as_str());
        let label = keys.label(&row.id);
        let text = if waiting {
            RichText::new("Press a key…").strong()
        } else if label.is_empty() {
            RichText::new("none").weak()
        } else {
            RichText::new(&label).strong()
        };
        let button = egui::Button::new(text)
            .min_size(egui::vec2(130.0, 0.0))
            .selected(waiting);
        if ui
            .add(button)
            .on_hover_text(if waiting {
                "Esc keeps the key it has"
            } else {
                "Click, then press the new key"
            })
            .clicked()
        {
            *ask = Some(Ask::Wait(row.id.clone()));
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!label.is_empty(), egui::Button::new("Clear").small())
                .on_hover_text("No key for this")
                .clicked()
            {
                *ask = Some(Ask::Set(row.id.clone(), None));
            }
            let default = keys.default_of(&row.id);
            // For what has no default, Clear is the same.
            if keys.changed(&row.id)
                && let Some(c) = default
                && ui
                    .small_button("Reset")
                    .on_hover_text(format!("Back to {}", c.label()))
                    .clicked()
            {
                *ask = Some(Ask::Set(row.id.clone(), default));
            }
        });
        ui.end_row();
    }

    /// Under the row it is about: what is wrong, or who has the key.
    fn trouble(&self, ui: &mut egui::Ui, keys: &Keymap, id: &str, ask: &mut Option<Ask>) {
        if self.waiting.as_deref() == Some(id)
            && let Some(p) = &self.problem
        {
            ui.colored_label(AMBER, p);
            ui.label("");
            ui.label("");
            ui.end_row();
        }
        if let Some(c) = self.conflict.as_ref().filter(|c| c.id == id) {
            let names: Vec<String> = c.with.iter().map(|o| keys.title(o)).collect();
            let text = format!("{} is taken by: {}", c.chord.label(), names.join(", "));
            ui.add(egui::Label::new(RichText::new(text).color(AMBER)).wrap());
            if ui
                .button("Use it here")
                .on_hover_text("The other loses its key")
                .clicked()
            {
                *ask = Some(Ask::TakeOver);
            }
            if ui.button("Keep as it was").clicked() {
                *ask = Some(Ask::Dismiss);
            }
            ui.end_row();
        }
    }

    fn window(&mut self, ctx: &egui::Context, keys: &Keymap, rows: &[Row]) -> Option<Ask> {
        let mut ask = None;
        let screen = ctx.content_rect();
        let size = egui::vec2(
            (screen.width() - 80.0).clamp(200.0, 760.0),
            (screen.height() - 220.0).clamp(120.0, 640.0),
        );
        let modal = egui::Modal::new(egui::Id::unique("keyboard-shortcuts")).show(ctx, |ui| {
            ui.set_width(size.x);
            self.header(ui, &mut ask);
            egui::ScrollArea::vertical()
                .max_height(size.y)
                .min_scrolled_height(size.y)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let shown: Vec<&Row> = rows
                        .iter()
                        .filter(|r| {
                            self.matches(keys, r)
                                || self.waiting.as_ref() == Some(&r.id)
                                || self.conflict.as_ref().is_some_and(|c| c.id == r.id)
                        })
                        .collect();
                    if shown.is_empty() {
                        ui.label(RichText::new("Nothing matches.").weak());
                    }
                    for group in shown.chunk_by(|a, b| a.group == b.group) {
                        ui.add_space(8.0);
                        ui.strong(group[0].group);
                        egui::Grid::new(("shortcuts", group[0].group))
                            .num_columns(3)
                            .striped(true)
                            .min_col_width(60.0)
                            .show(ui, |ui| {
                                for r in group {
                                    self.row(ui, size.x - 290.0, keys, r, &mut ask);
                                    self.trouble(ui, keys, &r.id, &mut ask);
                                }
                            });
                    }
                });
        });
        if ask.is_none() && modal.should_close() {
            ask = Some(Ask::Close);
        }
        ask
    }
}

impl App {
    pub fn open_shortcuts(&mut self) {
        self.shortcuts.show();
    }

    /// The window at the workflows.
    pub(super) fn open_workflow_shortcuts(&mut self) {
        self.shortcuts.show();
        self.shortcuts.filter = "workflow".into();
    }

    /// Run what the keys pressed in this frame are bound to, or take them
    /// for the window that waits for a new one.
    pub(super) fn run_shortcuts(&mut self, ctx: &egui::Context) {
        if self.shortcuts.open && self.shortcuts.waiting.is_some() {
            let got = ctx.input_mut(|i| crate::keymap::capture(&mut i.events));
            if let Some((id, chord)) = got.and_then(|got| self.shortcuts.pressed(&self.keymap, got))
            {
                self.set_shortcut(ctx, &id, Some(chord));
            }
            return;
        }
        let view = view_id(self.view).unwrap_or_default();
        crate::keymap::set_find(ctx, &self.keymap, view);
        let typing = ctx.egui_wants_keyboard_input();
        let palette = self.palette.is_open();
        let dialog = ctx.memory(|m| m.top_modal_layer().is_some());
        // The editor's own search bar takes the key when it has the focus.
        let editor = crate::editor::editor_has_focus(ctx);
        let allowed = |id: &str| match id {
            // The kill switch works over everything.
            "agents.stop" => true,
            "palette" => palette || !dialog,
            "find" | "queue.find" => !editor && !palette && !dialog,
            // The editor with the focus converts; other text fields keep
            // these keys. What is left is told where they work.
            id if id.starts_with(CONVERT) => !editor && !typing && !palette && !dialog,
            _ => !palette && !dialog,
        };
        let keys = &self.keymap;
        let run =
            ctx.input_mut(|i| crate::keymap::take(&mut i.events, keys, view, typing, allowed));
        for id in run {
            self.run_action(ctx, &id);
        }
    }

    fn run_action(&mut self, ctx: &egui::Context, id: &str) {
        if let Some(name) = id.strip_prefix(WORKFLOW) {
            return self.run_workflow(name);
        }
        if id.starts_with(CONVERT) {
            let title = self.keymap.title(id);
            return self.log.info(format!(
                "{title}: select text in a message you can edit first (Replay, Intercept, Decoder)"
            ));
        }
        match id {
            "palette" => self.toggle_palette(ctx),
            "shortcuts" => self.open_shortcuts(),
            "menu.customise" => self.open_customise(),
            "appearance" => self.toggle_appearance(),
            "find" => {
                self.view = View::History;
                self.focus_filter = true;
            }
            "queue.find" => {
                self.proxy_pane = ProxyPane::Intercept;
                self.focus_icpt_filter = true;
            }
            // Nothing is forwarded that is not on screen.
            id if id.starts_with("queue.") && self.proxy_pane != ProxyPane::Intercept => {
                self.log.info(format!(
                    "{}: go to Proxy › Intercept first",
                    self.keymap.title(id)
                ));
            }
            "view.search" => self.search_open(),
            "nav.back" => self.nav_back(1),
            "nav.forward" => self.nav_forward(1),
            // Also before the daemon said whether agents run.
            "agents.stop" => {
                if !self.agent.state.policy.as_ref().is_some_and(|p| p.stopped) {
                    self.stop_agents();
                }
            }
            "queue.forward" => self.forward_selected(self.held_editor.is_modified()),
            "queue.forward-as-received" => self.forward_selected(false),
            "queue.forward-hold-response" => self.forward_and_hold_response(),
            "queue.drop" => self.drop_selected(),
            "queue.forward-all" => self.release_listed(false),
            "queue.drop-all" => self.release_listed(true),
            "replay.paste" => self.replay_paste(),
            "queue.to-replay" if self.held_is_sendable() => self.held_to_replay(),
            "queue.to-intruder" if self.held_is_sendable() && self.modules.shows("fuzzer") => {
                self.held_to_intruder();
            }
            "replay.to-intruder" if self.modules.shows("fuzzer") => self.replay_to_intruder(),
            "history.select-all" => {
                self.hist.selection = self.history.rows.iter().map(|r| r.id).collect();
            }
            "replay.save" => {
                if let Some(id) = self.replay_selected
                    && !self.replay_draft_hidden("save")
                {
                    self.backend
                        .save_replay(id, self.replay_editor.bytes().to_vec());
                }
            }
            "notes.save" => self.save_note(),
            "notes.paste-code" => self.note_paste_text(ctx, true),
            "replay.delete" => {
                if self.replay_confirm_delete.is_none() {
                    self.replay_ask_delete();
                }
            }
            "agent.approve" => self.approve_selected(),
            "agent.reject" => self.reject_selected(),
            "agent.reason" => self.agent.focus_reason = true,
            "proxy.toggle" => {
                if !self.run_listed(ctx, "proxy.stop") && !self.run_listed(ctx, "proxy.start") {
                    self.not_now(id);
                }
            }
            _ => {
                if !self.run_listed(ctx, id) {
                    self.not_now(id);
                }
            }
        }
    }

    /// Say why a key did nothing.
    fn not_now(&mut self, id: &str) {
        let title = self.keymap.title(id);
        let why = if id.starts_with("flow.") && self.selected_flow.is_none() {
            "select a flow first"
        } else {
            "not available now"
        };
        self.log.info(format!("{title}: {why}"));
    }

    /// Run a workflow on what is selected in the view shown.
    pub(super) fn run_workflow(&mut self, name: &str) {
        let started = self.start_workflow(name);
        if let Err(why) = started {
            self.log
                .info(format!("Workflow “{name}” was not run: {why}"));
        }
    }

    fn start_workflow(&mut self, name: &str) -> Result<(), &'static str> {
        if !self.modules.enabled("workflows") {
            return Err("the Workflows module is off");
        }
        if !self.workflow_menu.loaded {
            return Err("the workflows are not loaded yet");
        }
        let entry = self.workflow_menu.entries.iter().find(|e| e.name == name);
        let entry = entry.ok_or("this project has no workflow of that name")?;
        let target = self
            .workflow_target()
            .ok_or("select a request, a finding, an endpoint or an Intruder result first")?;
        if !entry.applies(target.kind()) {
            return Err("it does not run on what is selected");
        }
        // Its panel is about to show the run; a second press starts no second.
        let starting = |p: &super::workflow_run_panel::RunPanel| {
            p.job.is_none() && p.error.is_none() && !p.closed
        };
        if self.run_panel.as_ref().is_some_and(starting) {
            return Err("another one is still starting");
        }
        let pick = Pick::Run {
            name: entry.name.clone(),
            label: entry.label.clone(),
        };
        self.workflow_run_pick(pick, target);
        Ok(())
    }

    /// What is selected in the view shown, for a workflow to run on.
    pub(super) fn workflow_target(&self) -> Option<Target> {
        let listed = |id: &i64| self.history.rows.iter().any(|r| r.id == *id);
        match self.view {
            View::History => self.selected_flow.map(Target::Flow),
            View::SiteMap => self
                .selected_flow
                .filter(listed)
                .map(Target::Flow)
                .or_else(|| self.sitemap_selected_url().map(Target::Endpoint)),
            View::Findings => self.findings.selected.map(Target::Finding),
            View::Api => self.api_selected_flow().map(Target::Flow),
            View::Fuzzer => self
                .fuzzer
                .selected_result()
                .map(|(job, seq)| Target::Result { job, seq }),
            _ => None,
        }
    }

    fn set_shortcut(&mut self, ctx: &egui::Context, id: &str, chord: Option<Chord>) {
        self.keymap.set(id, chord);
        self.keep_shortcuts(ctx);
    }

    fn keep_shortcuts(&mut self, ctx: &egui::Context) {
        crate::keymap::set_active(ctx, &self.keymap);
        self.config.shortcuts = self.keymap.stored().clone();
        self.save_config();
    }

    fn shortcut_rows(&self) -> Vec<Row> {
        let tabs = self.modules.tabs();
        let tab_title = |id: &'static str| {
            let known = crate::modules::KNOWN_VIEWS.iter().find(|v| v.0 == id);
            known.map_or(id, |v| v.1)
        };
        let mut rows: Vec<Row> = Vec::new();
        for a in self.keymap.actions() {
            let places: Vec<&str> = a
                .scope
                .iter()
                .map(|v| tab_title(v.trim_start_matches('!')))
                .collect();
            let not = a.scope.first().is_some_and(|v| v.starts_with('!'));
            rows.push(Row {
                id: a.id.clone(),
                title: a.title.clone(),
                group: a.group,
                place: match places.as_slice() {
                    [] => String::new(),
                    p if not => format!("not in {}", p.join(" and ")),
                    p => format!("in {}", p.join(" and ")),
                },
                missing: false,
            });
        }
        // The extensions' views, after the app's.
        let mut views: Vec<Row> = tabs
            .iter()
            .filter(|t| t.id.starts_with("ext:"))
            .map(|t| Row {
                id: format!("{VIEW}{}", t.id),
                title: format!("Go to {}", t.title),
                group: crate::keymap::GROUP_VIEWS,
                place: "extension".into(),
                missing: false,
            })
            .collect();
        let mut flows: Vec<Row> = self
            .workflow_menu
            .entries
            .iter()
            .map(|e| Row {
                id: format!("{WORKFLOW}{}", e.name),
                title: format!("Run workflow {}", e.label),
                group: GROUP_WORKFLOWS,
                place: String::new(),
                missing: false,
            })
            .collect();
        for (list, prefix, group) in [
            (&mut views, "view.ext:", crate::keymap::GROUP_VIEWS),
            (&mut flows, WORKFLOW, GROUP_WORKFLOWS),
        ] {
            for id in self.keymap.dynamic_ids(prefix) {
                if !list.iter().any(|r| r.id == id) {
                    list.push(Row {
                        title: self.keymap.title(&id),
                        id,
                        group,
                        place: "not in this project".into(),
                        missing: true,
                    });
                }
            }
        }
        let at = rows
            .iter()
            .rposition(|r| r.group == crate::keymap::GROUP_VIEWS)
            .map_or(rows.len(), |i| i + 1);
        rows.splice(at..at, views);
        // Workflows come last in the catalogue.
        rows.extend(flows);
        rows
    }

    pub(super) fn shortcuts_window(&mut self, ctx: &egui::Context) {
        if !self.shortcuts.open {
            return;
        }
        let rows = self.shortcut_rows();
        let Some(ask) = self.shortcuts.window(ctx, &self.keymap, &rows) else {
            return;
        };
        let ui = &mut self.shortcuts;
        if !matches!(ask, Ask::ResetAll) {
            ui.reset_armed = false;
        }
        match ask {
            Ask::Wait(id) => {
                let same = ui.waiting.as_ref() == Some(&id);
                ui.waiting = (!same).then_some(id);
                ui.problem = None;
                ui.conflict = None;
                // The keyboard is the window's now, not the filter's.
                ctx.memory_mut(|m| {
                    if let Some(f) = m.focused() {
                        m.surrender_focus(f);
                    }
                });
            }
            Ask::Set(id, None) => {
                ui.waiting = None;
                ui.conflict = None;
                self.set_shortcut(ctx, &id, None);
            }
            Ask::Set(id, Some(chord)) => {
                ui.waiting = None;
                ui.conflict = None;
                if let Some((id, chord)) = ui.want(&self.keymap, id, chord) {
                    self.set_shortcut(ctx, &id, Some(chord));
                }
            }
            Ask::TakeOver => {
                if let Some(c) = ui.conflict.take() {
                    self.set_shortcut(ctx, &c.id, Some(c.chord));
                }
            }
            Ask::Dismiss => ui.conflict = None,
            Ask::ResetAll => {
                ui.reset_armed = false;
                ui.waiting = None;
                ui.conflict = None;
                self.keymap.reset_all();
                self.keep_shortcuts(ctx);
            }
            Ask::Close => ui.open = false,
        }
        ctx.request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chord(s: &str) -> Chord {
        Chord::parse(s).unwrap()
    }

    fn waiting(id: &str) -> ShortcutsUi {
        ShortcutsUi {
            open: true,
            waiting: Some(id.into()),
            ..Default::default()
        }
    }

    #[test]
    fn a_free_key_is_taken_at_once() {
        let keys = Keymap::default();
        let mut ui = waiting("workflow.scan");
        let got = ui.pressed(&keys, Capture::Pressed(chord("Ctrl+J")));
        assert_eq!(got, Some(("workflow.scan".into(), chord("Ctrl+J"))));
        assert!(ui.waiting.is_none());
    }

    #[test]
    fn a_key_in_use_is_asked_about_and_changes_nothing() {
        let mut keys = Keymap::default();
        let mut ui = waiting("workflow.scan");
        assert_eq!(ui.pressed(&keys, Capture::Pressed(chord("Ctrl+T"))), None);
        let c = ui.conflict.take().expect("asked");
        assert_eq!(
            (c.id.as_str(), c.with),
            ("workflow.scan", vec!["intercept".into()])
        );
        assert_eq!(keys.chord("intercept"), Some(chord("Ctrl+T")));
        // Going back to a default another action has now asks too.
        keys.set("workflow.scan", Some(chord("Ctrl+T")));
        let back = keys.default_of("intercept").unwrap();
        assert_eq!(ui.want(&keys, "intercept".into(), back), None);
        assert_eq!(ui.conflict.unwrap().with, ["workflow.scan"]);
    }

    #[test]
    fn a_key_the_app_needs_says_why_and_waits_for_another() {
        let keys = Keymap::default();
        let mut ui = waiting("log");
        assert_eq!(ui.pressed(&keys, Capture::Pressed(chord("Ctrl+C"))), None);
        assert!(ui.problem.as_ref().unwrap().contains("copies"));
        assert!(ui.waiting.is_some());
        assert_eq!(ui.pressed(&keys, Capture::Cancelled), None);
        assert!(ui.waiting.is_none() && ui.problem.is_none());
    }

    #[test]
    fn rows_are_found_by_name_place_and_key() {
        let keys = Keymap::default();
        let row = Row {
            id: "replay.send".into(),
            title: "Send".into(),
            group: "Replay",
            place: "in Replay".into(),
            missing: false,
        };
        let mut ui = ShortcutsUi::default();
        for (text, found) in [
            ("", true),
            ("REPLAY send", true),
            ("ctrl+", !cfg!(target_os = "macos")),
            ("drop", false),
        ] {
            ui.filter = text.into();
            assert_eq!(ui.matches(&keys, &row), found, "{text}");
        }
        ui.filter.clear();
        ui.changed_only = true;
        assert!(!ui.matches(&keys, &row));
    }

    /// The window draws every row, and a click on a key waits for a new one.
    #[test]
    fn the_window_draws() {
        let ctx = egui::Context::default();
        let keys = Keymap::default();
        let mut ui = waiting("log");
        ui.problem = Some("no".into());
        ui.conflict = Some(Conflict {
            id: "log".into(),
            chord: chord("Ctrl+T"),
            with: vec!["intercept".into()],
        });
        let rows: Vec<Row> = keys
            .actions()
            .iter()
            .map(|a| Row {
                id: a.id.clone(),
                title: a.title.clone(),
                group: a.group,
                place: String::new(),
                missing: false,
            })
            .collect();
        for _ in 0..2 {
            let mut out = ctx.run_ui(egui::RawInput::default(), |u| {
                assert!(ui.window(u.ctx(), &keys, &rows).is_none());
            });
            out.textures_delta.clear();
        }
    }
}
