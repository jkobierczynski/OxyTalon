//! Proxy > Settings, **Message panes**: the editor for the project's message
//! panes (like Caido's Panes plugin). Each pane takes part of a message,
//! runs steps on it (Decoder codecs, a JSON path, a regex group, a header,
//! pretty JSON) and optionally an offline workflow, and shows the result as
//! a tab in History, the Site map, Replay, Intercept and Fuzzer results.
//! Edited as a draft and saved whole (`SetMessagePanes`); the daemon checks
//! it. The draft is plain JSON-shaped data: the window-free parts are
//! tested below.

use std::sync::mpsc::{Receiver, TryRecvError};

use eframe::egui::{self, RichText};
use serde_json::{Value, json};

use super::{AMBER, App, RED};
use crate::client::PanesCall;

const INPUTS: &[(&str, &str)] = &[
    ("request", "Request"),
    ("request_head", "Request head"),
    ("request_body", "Request body"),
    ("response", "Response"),
    ("response_head", "Response head"),
    ("response_body", "Response body"),
];
const LOCATIONS: [(&str, &str); 5] = [
    ("history", "History"),
    ("sitemap", "Site map"),
    ("replay", "Replay"),
    ("intercept", "Intercept"),
    ("fuzzer", "Fuzzer"),
];
const OPS: &[(&str, &str, &str)] = &[
    (
        "decode",
        "Decode",
        "codec: url, base64, base64url, hex, html, js, gzip, deflate, br, zstd, jwt",
    ),
    (
        "encode",
        "Encode",
        "codec: url, url-full, base64, base64url, hex, html, js, unicode, sha256, ...",
    ),
    (
        "json_path",
        "JSON path",
        "path: token, data.items[0].id, $[\"a.b\"]",
    ),
    (
        "regex",
        "Regex group",
        "pattern (Rust regex); group 0 is the whole match",
    ),
    ("header", "Header", "header name (first one, any case)"),
    ("pretty_json", "Pretty JSON", "re-indent JSON"),
    (
        "shell",
        "Shell command",
        "command run by the daemon host's shell; input on stdin, output from stdout",
    ),
];
const RENDERS: &[(&str, &str)] = &[("text", "Text"), ("json", "JSON"), ("hex", "Hex")];

/// One step being edited.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct StepDraft {
    pub op: String,
    /// The codec, path, pattern or header name.
    pub arg: String,
    /// The regex group.
    pub group: usize,
}

/// One pane being edited.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PaneDraft {
    pub id: String,
    pub title: String,
    pub enabled: bool,
    pub input: String,
    pub when: String,
    /// Shown in every view.
    pub everywhere: bool,
    pub show_in: [bool; 5],
    pub steps: Vec<StepDraft>,
    pub workflow: String,
    pub render: String,
}

impl PaneDraft {
    pub(crate) fn from_json(v: &Value) -> Self {
        let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        let show: Vec<&str> = v["show_in"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let steps = v["steps"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|st| StepDraft {
                        op: st["op"].as_str().unwrap_or("decode").to_string(),
                        arg: ["codec", "path", "pattern", "name", "command"]
                            .iter()
                            .find_map(|k| st[*k].as_str())
                            .unwrap_or_default()
                            .to_string(),
                        group: st["group"].as_u64().unwrap_or(0) as usize,
                    })
                    .collect()
            })
            .unwrap_or_default();
        Self {
            id: s("id"),
            title: s("title"),
            enabled: v["enabled"].as_bool().unwrap_or(true),
            input: v["input"].as_str().unwrap_or("response_body").to_string(),
            when: s("when"),
            everywhere: show.is_empty(),
            show_in: LOCATIONS.map(|(id, _)| show.contains(&id)),
            steps,
            workflow: s("workflow"),
            render: v["render"].as_str().unwrap_or("text").to_string(),
        }
    }

    pub(crate) fn to_json(&self) -> Value {
        let steps: Vec<Value> = self
            .steps
            .iter()
            .map(|st| match st.op.as_str() {
                "decode" | "encode" => json!({"op": st.op, "codec": st.arg.trim()}),
                "json_path" => json!({"op": "json_path", "path": st.arg.trim()}),
                "regex" => json!({"op": "regex", "pattern": st.arg, "group": st.group}),
                "header" => json!({"op": "header", "name": st.arg.trim()}),
                "shell" => json!({"op": "shell", "command": st.arg}),
                _ => json!({"op": "pretty_json"}),
            })
            .collect();
        let mut v = json!({
            "id": self.id.trim(),
            "title": self.title.trim(),
            "enabled": self.enabled,
            "input": self.input,
            "steps": steps,
            "render": self.render,
        });
        if !self.when.trim().is_empty() {
            v["when"] = json!(self.when.trim());
        }
        if !self.everywhere {
            v["show_in"] = json!(
                LOCATIONS
                    .iter()
                    .zip(self.show_in)
                    .filter(|(_, on)| *on)
                    .map(|((id, _), _)| *id)
                    .collect::<Vec<_>>()
            );
        }
        if !self.workflow.trim().is_empty() {
            v["workflow"] = json!(self.workflow.trim());
        }
        v
    }

    /// A new pane with an id no other pane has.
    pub(crate) fn new_in(list: &[PaneDraft]) -> Self {
        let mut n = list.len() + 1;
        while list.iter().any(|p| p.id == format!("pane-{n}")) {
            n += 1;
        }
        Self {
            id: format!("pane-{n}"),
            title: format!("Pane {n}"),
            enabled: true,
            input: "response_body".into(),
            when: String::new(),
            everywhere: true,
            show_in: [false; 5],
            steps: vec![StepDraft {
                op: "decode".into(),
                arg: "base64".into(),
                group: 0,
            }],
            workflow: String::new(),
            render: "text".into(),
        }
    }
}

fn list_of(v: &Value, key: &str) -> Vec<PaneDraft> {
    v[key]
        .as_array()
        .map(|a| a.iter().map(PaneDraft::from_json).collect())
        .unwrap_or_default()
}

/// The section's state.
#[derive(Default)]
pub(crate) struct PanesSettings {
    loaded: bool,
    saved: Vec<PaneDraft>,
    pub(crate) draft: Vec<PaneDraft>,
    defaults: Vec<PaneDraft>,
    is_default: bool,
    selected: Option<usize>,
    pending: Option<(PanesCall, Receiver<Result<Value, String>>)>,
    status: Option<(bool, String)>,
    test_flow: String,
    test: Option<Value>,
    /// Whether the daemon allows shell steps.
    shell_enabled: bool,
    /// The pending call switches shell steps (only that is taken back).
    shell_call: bool,
    /// "Allow shell commands" was clicked once (a second click confirms).
    shell_confirm: bool,
}

impl PanesSettings {
    pub(super) fn dirty(&self) -> bool {
        self.draft != self.saved
    }

    pub(super) fn drop_edits(&mut self) {
        self.draft = self.saved.clone();
        self.selected = None;
    }

    /// Somebody else changed the panes: ask again, if they were shown.
    pub(super) fn forget(&mut self) {
        self.loaded = false;
    }

    /// The daemon's panes. An unsaved draft stays, unless it was `saved`.
    fn take(&mut self, v: &Value, saved: bool) {
        let keep = self.dirty() && !saved;
        self.saved = list_of(v, "panes");
        if !keep {
            self.draft = self.saved.clone();
        }
        self.defaults = list_of(v, "defaults");
        self.is_default = v["is_default"].as_bool().unwrap_or(false);
        self.shell_enabled = v["shell_enabled"].as_bool().unwrap_or(false);
        if self.selected.is_some_and(|i| i >= self.draft.len()) {
            self.selected = None;
        }
    }
}

impl App {
    /// The Message panes section of Proxy > Settings.
    pub(super) fn panes_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Message panes");
        ui.label(
            RichText::new(
                "Tabs of your own next to Pretty, Raw and Hex (like Caido's Panes). Each takes part of \
                 a message, runs the steps on it in order (and a saved workflow, offline, if named) and \
                 shows the result. A pane shows only on messages its \"when\" query matches and that \
                 give it something to show. Steps run in the daemon; nothing is sent.",
            )
            .weak(),
        );
        let st = &mut self.panes_settings;
        if !st.loaded && self.backend.is_connected() {
            st.loaded = true;
            st.pending = Some((
                PanesCall::Get,
                self.backend.panes_json(PanesCall::Get, json!({})),
            ));
        }
        if let Some((call, rx)) = &st.pending {
            let call = *call;
            match rx.try_recv() {
                Ok(r) => {
                    st.pending = None;
                    match (call, r) {
                        (PanesCall::Run, Ok(v)) => st.test = Some(v),
                        (PanesCall::Run, Err(e)) => st.status = Some((false, e)),
                        (_, Ok(v)) if std::mem::take(&mut st.shell_call) => {
                            st.shell_enabled = v["shell_enabled"].as_bool().unwrap_or(false);
                            st.status = Some((
                                true,
                                if st.shell_enabled {
                                    "shell commands allowed".into()
                                } else {
                                    "shell commands switched off".into()
                                },
                            ));
                            self.panes_gen += 1;
                        }
                        (_, Ok(v)) => {
                            st.take(&v, call == PanesCall::Set);
                            if call == PanesCall::Set {
                                st.status = Some((true, "saved".into()));
                                self.panes_gen += 1;
                            }
                        }
                        (_, Err(e)) => {
                            st.shell_call = false;
                            st.status = Some((false, e));
                        }
                    }
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => st.pending = None,
            }
        }
        let st = &mut self.panes_settings;
        let dirty = st.dirty();
        let busy = st.pending.is_some();
        let mut send: Option<(PanesCall, Value)> = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(dirty && !busy, egui::Button::new("Save panes"))
                .clicked()
            {
                let panes: Vec<Value> = st.draft.iter().map(PaneDraft::to_json).collect();
                send = Some((PanesCall::Set, json!({"panes": panes})));
            }
            if ui.add_enabled(dirty, egui::Button::new("Revert")).clicked() {
                st.draft = st.saved.clone();
                st.status = None;
            }
            if ui.button("Add pane").clicked() {
                st.draft.push(PaneDraft::new_in(&st.draft));
                st.selected = Some(st.draft.len() - 1);
            }
            let missing: Vec<PaneDraft> = st
                .defaults
                .iter()
                .filter(|d| !st.draft.iter().any(|p| p.id == d.id))
                .cloned()
                .collect();
            ui.add_enabled_ui(!missing.is_empty(), |ui| {
                ui.menu_button("Add a default ▾", |ui| {
                    for d in missing {
                        if ui.button(&d.title).clicked() {
                            st.draft.push(d);
                            st.selected = Some(st.draft.len() - 1);
                            ui.close();
                        }
                    }
                });
            });
            if ui
                .add_enabled(!busy, egui::Button::new("Reset to defaults"))
                .on_hover_text("Forget the saved panes; the default ones apply")
                .clicked()
            {
                send = Some((PanesCall::Set, json!({"reset": true})));
            }
            if dirty {
                ui.label(RichText::new("unsaved changes").color(AMBER));
            } else if st.is_default {
                ui.label(RichText::new("default panes").weak());
            }
            if let Some((ok, m)) = &st.status {
                ui.label(RichText::new(m).color(if *ok {
                    ui.visuals().weak_text_color()
                } else {
                    RED
                }));
            }
        });

        // Shell commands: off unless a person allows them.
        ui.horizontal_wrapped(|ui| {
            if st.shell_enabled {
                ui.label(RichText::new("Shell commands: allowed").color(AMBER))
                    .on_hover_text(
                        "Shell steps run on the daemon's host with your rights. Agents never run them.",
                    );
                if ui
                    .add_enabled(!busy, egui::Button::new("Switch off"))
                    .clicked()
                {
                    st.shell_call = true;
                    send = Some((PanesCall::Set, json!({"shell": false})));
                }
            } else {
                ui.label(RichText::new("Shell commands: off").weak());
                let label = if st.shell_confirm {
                    "Click again to allow"
                } else {
                    "Allow shell commands…"
                };
                if ui
                    .add_enabled(!busy, egui::Button::new(label))
                    .on_hover_text(
                        "Lets a pane run a command on the daemon's host (the input on stdin, its \
                         output shown). Only you can switch this; agents never run shell steps.",
                    )
                    .clicked()
                {
                    if st.shell_confirm {
                        st.shell_confirm = false;
                        st.shell_call = true;
                        send = Some((PanesCall::Set, json!({"shell": true})));
                    } else {
                        st.shell_confirm = true;
                    }
                }
                if st.draft.iter().any(|p| p.steps.iter().any(|s| s.op == "shell")) {
                    ui.label(
                        RichText::new("a pane has a shell step: it cannot be saved or run while off")
                            .color(AMBER),
                    );
                }
            }
        });

        // The list.
        let mut action: Option<(usize, i32)> = None;
        egui::Grid::new("msg-panes-list")
            .num_columns(6)
            .striped(true)
            .show(ui, |ui| {
                for (i, p) in st.draft.iter_mut().enumerate() {
                    ui.checkbox(&mut p.enabled, "").on_hover_text("On");
                    let sel = st.selected == Some(i);
                    if ui
                        .selectable_label(sel, RichText::new(&p.title).strong())
                        .clicked()
                    {
                        st.selected = if sel { None } else { Some(i) };
                    }
                    ui.label(RichText::new(&p.id).monospace().weak());
                    ui.label(
                        INPUTS
                            .iter()
                            .find(|(k, _)| *k == p.input)
                            .map_or(p.input.as_str(), |(_, l)| l),
                    );
                    ui.label(
                        RichText::new(
                            p.steps
                                .iter()
                                .map(|s| {
                                    if s.arg.is_empty() {
                                        s.op.clone()
                                    } else {
                                        format!("{} {}", s.op, s.arg)
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(" → "),
                        )
                        .weak(),
                    );
                    ui.horizontal(|ui| {
                        if ui.small_button("▲").clicked() {
                            action = Some((i, -1));
                        }
                        if ui.small_button("▼").clicked() {
                            action = Some((i, 1));
                        }
                        if ui.small_button("✕").on_hover_text("Remove").clicked() {
                            action = Some((i, 0));
                        }
                    });
                    ui.end_row();
                }
            });
        if let Some((i, d)) = action {
            match d {
                0 => {
                    st.draft.remove(i);
                    st.selected = None;
                }
                -1 if i > 0 => {
                    st.draft.swap(i, i - 1);
                    st.selected = Some(i - 1);
                }
                1 if i + 1 < st.draft.len() => {
                    st.draft.swap(i, i + 1);
                    st.selected = Some(i + 1);
                }
                _ => {}
            }
        }

        // The pane selected.
        if let Some(i) = st.selected
            && let Some(p) = st.draft.get_mut(i)
        {
            ui.add_space(crate::panes::z(6.0));
            egui::Frame::group(ui.style()).show(ui, |ui| pane_form(ui, i, p));
        }

        // Test on a stored flow, with the draft.
        ui.add_space(crate::panes::z(6.0));
        ui.horizontal(|ui| {
            ui.label("Test the draft on flow");
            ui.add(
                egui::TextEdit::singleline(&mut st.test_flow)
                    .hint_text("id")
                    .desired_width(crate::panes::z(70.0)),
            );
            let flow = st.test_flow.trim().parse::<i64>().ok();
            if ui
                .add_enabled(flow.is_some() && !busy, egui::Button::new("Test"))
                .clicked()
                && let Some(flow) = flow
            {
                let panes: Vec<Value> = st.draft.iter().map(PaneDraft::to_json).collect();
                st.test = None;
                send = Some((
                    PanesCall::Run,
                    json!({"flow": flow, "panes": panes, "include_empty": true}),
                ));
            }
        });
        if let Some(t) = &st.test {
            for p in t["panes"].as_array().into_iter().flatten() {
                let state = p["state"].as_str().unwrap_or("");
                let color = match state {
                    "ok" => ui.visuals().text_color(),
                    "error" => RED,
                    _ => ui.visuals().weak_text_color(),
                };
                let detail = p["text"]
                    .as_str()
                    .map(|t| t.chars().take(300).collect::<String>())
                    .or_else(|| p["base64"].as_str().map(|_| "(binary)".to_string()))
                    .or_else(|| p["error"].as_str().map(str::to_string))
                    .or_else(|| p["reason"].as_str().map(str::to_string))
                    .unwrap_or_default();
                ui.label(
                    RichText::new(format!(
                        "{} [{state}]: {}",
                        p["title"].as_str().unwrap_or(""),
                        detail.replace('\n', " ")
                    ))
                    .color(color),
                );
            }
        }
        if let Some((call, req)) = send {
            st.status = None;
            st.pending = Some((call, self.backend.panes_json(call, req)));
        }
    }
}

/// The form of one pane.
fn pane_form(ui: &mut egui::Ui, i: usize, p: &mut PaneDraft) {
    egui::Grid::new(("msg-pane-form", i))
        .num_columns(2)
        .show(ui, |ui| {
            ui.label("Title");
            ui.text_edit_singleline(&mut p.title);
            ui.end_row();
            ui.label("Id");
            ui.add(egui::TextEdit::singleline(&mut p.id).hint_text("a-z, 0-9 and -"));
            ui.end_row();
            ui.label("Input");
            egui::ComboBox::from_id_salt(("msg-pane-input", i))
                .selected_text(
                    INPUTS
                        .iter()
                        .find(|(k, _)| *k == p.input)
                        .map_or(p.input.as_str(), |(_, l)| l),
                )
                .show_ui(ui, |ui| {
                    for (k, l) in INPUTS {
                        ui.selectable_value(&mut p.input, (*k).to_string(), *l);
                    }
                });
            ui.end_row();
            ui.label("Show when");
            ui.add(
                egui::TextEdit::singleline(&mut p.when)
                    .hint_text(r#"a flow query, e.g. resp.body~"token" (empty: always)"#)
                    .desired_width(crate::panes::z(420.0)),
            );
            ui.end_row();
            ui.label("Show in");
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut p.everywhere, "Everywhere");
                ui.add_enabled_ui(!p.everywhere, |ui| {
                    for (j, (_, l)) in LOCATIONS.iter().enumerate() {
                        ui.checkbox(&mut p.show_in[j], *l);
                    }
                });
            });
            ui.end_row();
            ui.label("Steps");
            ui.vertical(|ui| steps_ui(ui, i, &mut p.steps));
            ui.end_row();
            ui.label("Workflow");
            ui.add(
                egui::TextEdit::singleline(&mut p.workflow)
                    .hint_text("a saved workflow run offline on the result (optional)")
                    .desired_width(crate::panes::z(300.0)),
            );
            ui.end_row();
            ui.label("Show as");
            ui.horizontal(|ui| {
                for (k, l) in RENDERS {
                    ui.radio_value(&mut p.render, (*k).to_string(), *l);
                }
            });
            ui.end_row();
        });
}

fn steps_ui(ui: &mut egui::Ui, i: usize, steps: &mut Vec<StepDraft>) {
    let mut action: Option<(usize, i32)> = None;
    for (j, s) in steps.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.label(format!("{}.", j + 1));
            let (_, label, hint) = OPS
                .iter()
                .find(|(k, ..)| *k == s.op)
                .copied()
                .unwrap_or(("", "?", ""));
            egui::ComboBox::from_id_salt(("msg-pane-op", i, j))
                .selected_text(label)
                .show_ui(ui, |ui| {
                    for (k, l, _) in OPS {
                        ui.selectable_value(&mut s.op, (*k).to_string(), *l);
                    }
                });
            if s.op != "pretty_json" {
                ui.add(
                    egui::TextEdit::singleline(&mut s.arg)
                        .hint_text(hint)
                        .desired_width(crate::panes::z(260.0)),
                );
            }
            if s.op == "regex" {
                ui.label("group");
                ui.add(egui::DragValue::new(&mut s.group).range(0..=32));
            }
            if ui.small_button("▲").clicked() {
                action = Some((j, -1));
            }
            if ui.small_button("▼").clicked() {
                action = Some((j, 1));
            }
            if ui.small_button("✕").clicked() {
                action = Some((j, 0));
            }
        });
    }
    if let Some((j, d)) = action {
        match d {
            0 => {
                steps.remove(j);
            }
            -1 if j > 0 => steps.swap(j, j - 1),
            1 if j + 1 < steps.len() => steps.swap(j, j + 1),
            _ => {}
        }
    }
    if ui.small_button("+ Add step").clicked() {
        steps.push(StepDraft {
            op: "decode".into(),
            arg: String::new(),
            group: 0,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drafts_round_trip_the_daemons_json() {
        let v = json!({
            "id": "bearer-jwt", "title": "Bearer JWT", "enabled": false,
            "input": "request_head", "when": "req.head~\"bearer\"",
            "show_in": ["history", "replay"],
            "steps": [
                {"op": "regex", "pattern": "bearer (\\S+)", "group": 1},
                {"op": "decode", "codec": "jwt"},
                {"op": "json_path", "path": "a.b"},
                {"op": "header", "name": "X-A"},
                {"op": "pretty_json"},
                {"op": "shell", "command": "jq -r .a"}
            ],
            "workflow": "wf", "render": "json"
        });
        let d = PaneDraft::from_json(&v);
        assert!(!d.enabled && !d.everywhere);
        assert_eq!(d.show_in, [true, false, true, false, false]);
        assert_eq!(d.steps[0].group, 1);
        assert_eq!(d.to_json(), v);
    }

    #[test]
    fn everywhere_and_no_workflow_are_left_out() {
        let d = PaneDraft::new_in(&[]);
        let v = d.to_json();
        assert_eq!(v["id"], "pane-1");
        assert!(
            v.get("show_in").is_none() && v.get("workflow").is_none() && v.get("when").is_none()
        );
        let other = PaneDraft::new_in(&[d]);
        assert_eq!(other.id, "pane-2");
    }
}
