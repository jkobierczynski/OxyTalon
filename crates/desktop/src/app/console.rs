//! The Console view: run a shell command on the daemon's host and watch its
//! output stream live, with a Stop. Person-only, off unless switched on;
//! nothing here has engine logic — it uses the `Console*` RPCs through
//! `Backend::console`. There is no interactive stdin and no terminal: a
//! command runs to its end (or until stopped) and its stdout and stderr are
//! shown as they arrive.

use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use egui::RichText;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{AMBER, App, GREEN, RED};

/// How often a running console is polled for new output.
const POLL: Duration = Duration::from_millis(300);
/// How often the console list is refreshed.
const LIST_REFRESH: Duration = Duration::from_secs(2);

/// One console, as `ConsoleList`/`ConsoleStart`/`ConsoleStop` give its info.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub(super) struct ConsoleRow {
    pub id: u64,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub exit: Option<i64>,
    /// Output bytes dropped from the front of the buffer (0 while it fits).
    #[serde(default)]
    pub dropped: u64,
}

#[derive(Default)]
pub(super) struct ConsoleUi {
    /// Whether consoles are switched on, once a list has answered.
    shell_enabled: Option<bool>,
    consoles: Vec<ConsoleRow>,
    selected: Option<u64>,
    /// The selected console's output so far and the next sequence to ask for.
    output: String,
    after: u64,
    /// The console the buffered `output` belongs to.
    output_for: Option<u64>,
    command: String,
    list_rx: Option<Receiver<Result<Value, String>>>,
    get_rx: Option<Receiver<Result<Value, String>>>,
    action_rx: Option<Receiver<Result<Value, String>>>,
    last_list: Option<Instant>,
    last_get: Option<Instant>,
    /// The state the selected console was in at the last output fetch. The
    /// output is fetched once when selected and again whenever the state
    /// changes, so an exited console (which streams nothing new) still shows
    /// its output and the final output after a run ends is not missed.
    last_get_state: Option<String>,
    error: Option<String>,
}

impl ConsoleUi {
    fn selected_row(&self) -> Option<&ConsoleRow> {
        let id = self.selected?;
        self.consoles.iter().find(|c| c.id == id)
    }
}

impl App {
    pub(super) fn console_view(&mut self, ui: &mut egui::Ui) {
        self.console_poll();
        if self.backend.is_connected() {
            if self.console.shell_enabled.is_none() && self.console.list_rx.is_none() {
                self.console.list_rx = Some(self.backend.console("list", json!({})));
            }
            if self
                .console
                .last_list
                .is_none_or(|t| t.elapsed() >= LIST_REFRESH)
                && self.console.list_rx.is_none()
            {
                self.console.last_list = Some(Instant::now());
                self.console.list_rx = Some(self.backend.console("list", json!({})));
            }
            // Fetch the selected console's output: once when it is selected
            // (even if it has already exited — it streams nothing new, so a
            // running-only poll would leave the pane empty), while it runs, and
            // once more after its state changes (to capture the final output).
            let sel_state = self.console.selected_row().map(|c| c.state.clone());
            if wants_fetch(sel_state.as_deref(), self.console.last_get_state.as_deref())
                && self.console.get_rx.is_none()
                && self.console.last_get.is_none_or(|t| t.elapsed() >= POLL)
                && let Some(id) = self.console.selected
            {
                self.console.last_get = Some(Instant::now());
                self.console.get_rx = Some(
                    self.backend
                        .console("get", json!({ "id": id, "after": self.console.after })),
                );
            }
        }
        if self.console.get_rx.is_some() || self.console.action_rx.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(150));
        } else if self
            .console
            .selected_row()
            .is_some_and(|c| c.state == "running")
        {
            ui.ctx().request_repaint_after(POLL);
        }

        self.console_bar(ui);
        ui.separator();
        crate::panes::Pane::left("console-list")
            .resizable(true)
            .default_size(260.0)
            .min_size(160.0)
            .show(ui, |ui| self.console_list(ui));
        self.console_output(ui);
    }

    /// The top bar: the on/off switch and the command field.
    fn console_bar(&mut self, ui: &mut egui::Ui) {
        if let Some(e) = &self.console.error {
            ui.label(RichText::new(e).color(RED));
        }
        let on = self.console.shell_enabled;
        ui.horizontal_wrapped(|ui| match on {
            Some(true) => {
                ui.label(RichText::new("Consoles are on.").color(GREEN));
                if ui
                    .button("Switch off")
                    .on_hover_text("Stop allowing new consoles")
                    .clicked()
                {
                    self.console.action_rx =
                        Some(self.backend.console("shell", json!({ "enabled": false })));
                }
            }
            Some(false) => {
                ui.label(RichText::new("Consoles are off.").color(AMBER));
                if ui
                    .button("Allow consoles")
                    .on_hover_text(
                        "Let the CLI and workflow steps run shell commands on the \
                             daemon's host. Person-only; agents never open a console.",
                    )
                    .clicked()
                {
                    self.console.action_rx =
                        Some(self.backend.console("shell", json!({ "enabled": true })));
                }
            }
            None => {
                ui.label(RichText::new("…").weak());
            }
        });
        if on != Some(true) {
            ui.label(
                RichText::new(
                    "A console runs a command on the daemon's host and streams its output. \
                     There is no interactive input and no terminal.",
                )
                .weak(),
            );
            return;
        }
        ui.horizontal(|ui| {
            ui.label("Command:");
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.console.command)
                    .desired_width(ui.available_width() - 80.0)
                    .hint_text("e.g. whois example.com"),
            );
            let run = ui.button("Run").on_hover_text("Start the command");
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (run.clicked() || enter) && !self.console.command.trim().is_empty() {
                let command = self.console.command.trim().to_string();
                self.console.action_rx =
                    Some(self.backend.console("start", json!({ "command": command })));
            }
        });
    }

    /// The left column: every console, newest first, with Stop.
    fn console_list(&mut self, ui: &mut egui::Ui) {
        ui.heading("Consoles");
        if self.console.consoles.is_empty() {
            ui.label(RichText::new("No console yet.").weak());
            return;
        }
        let mut pick = None;
        let mut stop = None;
        egui::ScrollArea::vertical()
            .id_salt("console-rows")
            .show(ui, |ui| {
                for c in &self.console.consoles {
                    let running = c.state == "running";
                    let label = format!("#{}  {}", c.id, c.command);
                    let resp = ui
                        .selectable_label(self.console.selected == Some(c.id), label)
                        .on_hover_text(&c.command);
                    if resp.clicked() {
                        pick = Some(c.id);
                    }
                    ui.horizontal(|ui| {
                        let color = if running {
                            GREEN
                        } else {
                            state_color(&c.state)
                        };
                        ui.label(RichText::new(&c.state).small().color(color));
                        if let Some(code) = c.exit {
                            ui.label(RichText::new(format!("exit {code}")).small().weak());
                        }
                        if running && ui.small_button("Stop").clicked() {
                            stop = Some(c.id);
                        }
                    });
                    ui.separator();
                }
            });
        if let Some(id) = pick {
            if self.console.selected != Some(id) {
                self.console.output.clear();
                self.console.after = 0;
                self.console.output_for = Some(id);
                // Fetch the new selection's output at once, even if it exited.
                self.console.last_get_state = None;
                self.console.last_get = None;
            }
            self.console.selected = Some(id);
        }
        if let Some(id) = stop {
            self.console.action_rx = Some(self.backend.console("stop", json!({ "id": id })));
        }
    }

    /// The right pane: the selected console's streamed output.
    fn console_output(&mut self, ui: &mut egui::Ui) {
        let Some(row) = self.console.selected_row().cloned() else {
            ui.label(RichText::new("Pick a console to see its output.").weak());
            return;
        };
        ui.horizontal(|ui| {
            ui.heading(format!("#{}", row.id));
            ui.label(RichText::new(&row.command).monospace());
        });
        ui.horizontal(|ui| {
            let running = row.state == "running";
            let color = if running {
                GREEN
            } else {
                state_color(&row.state)
            };
            ui.label(RichText::new(&row.state).color(color));
            if let Some(code) = row.exit {
                ui.label(RichText::new(format!("exit {code}")).weak());
            }
            if row.dropped > 0 {
                ui.label(
                    RichText::new("(early output dropped — buffer full)")
                        .small()
                        .color(AMBER),
                );
            }
            if running && ui.button("Stop").clicked() {
                self.console.action_rx =
                    Some(self.backend.console("stop", json!({ "id": row.id })));
            }
        });
        ui.separator();
        let running = row.state == "running";
        egui::ScrollArea::vertical()
            .id_salt("console-output")
            .auto_shrink([false, false])
            .stick_to_bottom(running)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.console.output.as_str())
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .interactive(false),
                );
            });
    }

    fn console_poll(&mut self) {
        if let Some(rx) = &self.console.list_rx
            && let Ok(r) = rx.try_recv()
        {
            self.console.list_rx = None;
            match r {
                Ok(v) => {
                    self.console.error = None;
                    self.console.shell_enabled =
                        Some(v["shell_enabled"].as_bool().unwrap_or(false));
                    self.console.consoles = v["consoles"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|c| serde_json::from_value(c.clone()).ok())
                                .collect()
                        })
                        .unwrap_or_default();
                }
                Err(e) => self.console.error = Some(e),
            }
        }
        if let Some(rx) = &self.console.get_rx
            && let Ok(r) = rx.try_recv()
        {
            self.console.get_rx = None;
            if let Ok(v) = r {
                let id = v["info"]["id"].as_u64();
                // Only append if this answer is for the console on screen.
                if id == self.console.output_for || self.console.output_for.is_none() {
                    self.console.output_for = id;
                    // Record the state the daemon reported with this output
                    // (atomic with the chunks), so an exited console is not
                    // polled forever but a later state change forces one more
                    // fetch for the final output.
                    if id == self.console.selected {
                        self.console.last_get_state =
                            v["info"]["state"].as_str().map(str::to_string);
                    }
                    if let Some(chunks) = v["chunks"].as_array() {
                        for ch in chunks {
                            if let Some(text) = ch["text"].as_str() {
                                self.console.output.push_str(text);
                            }
                        }
                    }
                    if let Some(next) = v["next_seq"].as_u64() {
                        self.console.after = next;
                    }
                }
                // Fold the fresh state into the list so the view updates at once.
                if let (Some(id), Some(info)) = (id, v.get("info"))
                    && let Ok(row) = serde_json::from_value::<ConsoleRow>(info.clone())
                    && let Some(c) = self.console.consoles.iter_mut().find(|c| c.id == id)
                {
                    *c = row;
                }
            }
        }
        if let Some(rx) = &self.console.action_rx
            && let Ok(r) = rx.try_recv()
        {
            self.console.action_rx = None;
            match r {
                Ok(v) => {
                    self.console.error = None;
                    if let Some(on) = v["shell_enabled"].as_bool() {
                        self.console.shell_enabled = Some(on);
                    }
                    // A start reply carries the new console's info.
                    if let Some(id) = v["id"].as_u64() {
                        if let Ok(row) = serde_json::from_value::<ConsoleRow>(v.clone()) {
                            self.console.consoles.retain(|c| c.id != id);
                            self.console.consoles.insert(0, row);
                        }
                        self.console.selected = Some(id);
                        self.console.output.clear();
                        self.console.after = 0;
                        self.console.output_for = Some(id);
                        self.console.command.clear();
                    }
                    // Refresh the list after any action.
                    self.console.last_list = None;
                }
                Err(e) => self.console.error = Some(e),
            }
        }
    }
}

/// A colour for a console's end state (running is handled by the caller).
/// Whether the selected console's output should be (re)fetched now, given its
/// current state and the state recorded at the last fetch. The output is
/// fetched once when a console is selected (`last_get_state` is `None`, so an
/// already-exited console still shows its output), every poll while it runs,
/// and once more after its state changes (so the final output of a finished run
/// is not missed).
fn wants_fetch(sel_state: Option<&str>, last_get_state: Option<&str>) -> bool {
    sel_state == Some("running") || sel_state != last_get_state
}

fn state_color(state: &str) -> egui::Color32 {
    match state {
        "running" => GREEN,
        "failed" | "error" => RED,
        "stopped" => AMBER,
        _ => egui::Color32::GRAY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_reply_fills_the_switch_and_rows() {
        let mut ui = ConsoleUi::default();
        let v = json!({
            "shell_enabled": true,
            "consoles": [
                {"id": 2, "command": "sleep 1", "state": "running"},
                {"id": 1, "command": "echo hi", "state": "finished", "exit": 0},
            ]
        });
        ui.shell_enabled = Some(v["shell_enabled"].as_bool().unwrap());
        ui.consoles = v["consoles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| serde_json::from_value(c.clone()).unwrap())
            .collect();
        assert_eq!(ui.shell_enabled, Some(true));
        assert_eq!(ui.consoles.len(), 2);
        ui.selected = Some(1);
        assert_eq!(ui.selected_row().unwrap().exit, Some(0));
    }

    #[test]
    fn an_exited_console_is_still_fetched_when_selected() {
        // Just selected (nothing fetched yet): fetch, even though it exited.
        assert!(wants_fetch(Some("exited"), None));
        // A running console keeps being polled.
        assert!(wants_fetch(Some("running"), Some("running")));
        // Running -> exited: one more fetch to capture the final output.
        assert!(wants_fetch(Some("exited"), Some("running")));
        // Already fetched at its final state: no more polling.
        assert!(!wants_fetch(Some("exited"), Some("exited")));
        assert!(!wants_fetch(Some("failed"), Some("failed")));
        // Nothing selected: nothing to fetch.
        assert!(!wants_fetch(None, None));
    }

    #[test]
    fn the_engine_console_shape_deserialises() {
        // The daemon serialises `ConsoleInfo` with a numeric `dropped` count and
        // extra fields (`started_ms`, `ended_ms`). A row must still parse, or the
        // list silently empties and nothing ever shows.
        let v = json!({
            "id": 3,
            "command": "ping -n 5 127.0.0.1",
            "state": "exited",
            "started_ms": 1_700_000_000_000i64,
            "ended_ms": 1_700_000_005_000i64,
            "exit": 0,
            "dropped": 0,
        });
        let row: ConsoleRow = serde_json::from_value(v).expect("engine row must parse");
        assert_eq!(row.id, 3);
        assert_eq!(row.state, "exited");
        assert_eq!(row.dropped, 0);

        // And from the list reply, which is the path the Console view uses.
        let list = json!({
            "shell_enabled": true,
            "consoles": [{
                "id": 1, "command": "ipconfig /all", "state": "running",
                "started_ms": 1i64, "ended_ms": null, "exit": null, "dropped": 2,
            }],
        });
        let rows: Vec<ConsoleRow> = list["consoles"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| serde_json::from_value(c.clone()).ok())
            .collect();
        assert_eq!(rows.len(), 1, "a real console must survive the filter_map");
        assert_eq!(rows[0].dropped, 2);
    }

    #[test]
    fn state_colours_differ() {
        assert_eq!(state_color("running"), GREEN);
        assert_eq!(state_color("failed"), RED);
        assert_ne!(state_color("stopped"), state_color("finished"));
    }
}
