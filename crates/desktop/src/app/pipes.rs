//! External tools (pipes, like Burp's Piper extension): the right-click
//! menu's **Pipe through**, the window with a tool's output, and the editor
//! of the saved tools in Proxy > Settings. The daemon runs the tools
//! (`RunPipe`); this side sends the bytes and puts the answer back, in
//! Replay and Intercept, or shows it.

use std::ops::Range;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use serde_json::{Value, json};

use super::{AMBER, App, RED};
use crate::client::PipesCall;
use crate::editor::{ByteEditor, PipeAsk, PipeEntry, PipeLibrary};

type Pending = Receiver<Result<Value, String>>;

/// Where a picked tool's bytes came from.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Source {
    Held(u64),
    Replay(i64),
    /// A stored flow: its response side, and as it was received.
    Flow {
        id: i64,
        response: bool,
        original: bool,
    },
}

/// A tool that is running.
struct Run {
    title: String,
    source: Source,
    range: Range<usize>,
    /// The editor's generation when the bytes were taken: the output goes
    /// back only into the message it was made from.
    generation: u64,
    rx: Pending,
}

/// The output window.
struct Shown {
    title: String,
    /// Why the output is here and not in the message, and the tool's notes.
    notes: Vec<String>,
    error: Option<String>,
    view: ByteEditor,
}

/// One tool being edited.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ToolDraft {
    pub id: String,
    pub title: String,
    pub enabled: bool,
    pub shell: bool,
    /// The program and its arguments, one per line.
    pub args: String,
    pub command: String,
    pub part: String,
    pub timeout_s: u32,
}

const PARTS: [(&str, &str); 3] = [
    ("body", "Body (decoded)"),
    ("head", "Head"),
    ("message", "Whole message"),
];

impl ToolDraft {
    pub(crate) fn from_json(v: &Value) -> Self {
        let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        Self {
            id: s("id"),
            title: s("title"),
            enabled: v["enabled"].as_bool().unwrap_or(true),
            shell: v["command"].is_string(),
            args: v["args"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            command: s("command"),
            part: v["part"].as_str().unwrap_or("body").to_string(),
            timeout_s: v["timeout_s"].as_u64().unwrap_or(10) as u32,
        }
    }

    pub(crate) fn to_json(&self) -> Value {
        let mut v = json!({
            "id": self.id.trim(),
            "title": self.title.trim(),
            "enabled": self.enabled,
            "part": self.part,
            "timeout_s": self.timeout_s,
        });
        if self.shell {
            v["command"] = json!(self.command);
        } else {
            v["args"] = json!(self.args.lines().collect::<Vec<_>>());
        }
        v
    }

    fn new_in(list: &[ToolDraft]) -> Self {
        let mut n = list.len() + 1;
        while list.iter().any(|t| t.id == format!("tool-{n}")) {
            n += 1;
        }
        Self {
            id: format!("tool-{n}"),
            title: format!("Tool {n}"),
            enabled: true,
            shell: false,
            args: "jq\n.".into(),
            command: String::new(),
            part: "body".into(),
            timeout_s: 10,
        }
    }

    fn runs(&self) -> String {
        if self.shell {
            format!("shell: {}", self.command)
        } else {
            self.args.lines().collect::<Vec<_>>().join(" ")
        }
    }
}

#[derive(Default)]
pub(super) struct Pipes {
    /// The daemon answered, or was asked, on this connection.
    asked: bool,
    asked_at: Option<Instant>,
    get: Option<Pending>,
    allowed: bool,
    saved: Vec<ToolDraft>,
    draft: Vec<ToolDraft>,
    selected: Option<usize>,
    /// The save or switch under way; whether it was the switch.
    set: Option<(bool, Pending)>,
    status: Option<(bool, String)>,
    confirm: bool,
    test_flow: String,
    test_response: bool,
    test: Option<Pending>,
    runs: Vec<Run>,
    shown: Option<Shown>,
}

impl Pipes {
    /// Ask again: another connection, or the modules changed.
    pub(super) fn dirty(&self) -> bool {
        self.draft != self.saved
    }

    pub(super) fn drop_edits(&mut self) {
        self.draft = self.saved.clone();
    }

    pub(super) fn forget(&mut self) {
        self.asked = false;
    }

    /// The daemon's answer. An unsaved draft stays.
    fn take(&mut self, v: &Value, saved: bool) {
        let dirty = self.dirty();
        self.allowed = v["allowed"].as_bool().unwrap_or(false);
        self.saved = v["tools"]
            .as_array()
            .into_iter()
            .flatten()
            .map(ToolDraft::from_json)
            .collect();
        if saved || !dirty {
            self.draft = self.saved.clone();
            if self.selected.is_some_and(|i| i >= self.draft.len()) {
                self.selected = None;
            }
        }
    }

    fn library(&self) -> PipeLibrary {
        PipeLibrary {
            allowed: self.allowed,
            tools: self
                .saved
                .iter()
                .filter(|t| t.enabled)
                .map(|t| PipeEntry {
                    id: t.id.clone(),
                    title: t.title.clone(),
                    runs: t.runs(),
                })
                .collect(),
        }
    }

    fn show(&mut self, title: String, bytes: &[u8], notes: Vec<String>, error: Option<String>) {
        let mut view = ByteEditor::new("pipe-output", true);
        view.panes = crate::editor::Panes::Text;
        view.set(bytes.to_vec());
        self.shown = Some(Shown {
            title,
            notes,
            error,
            view,
        });
    }
}

/// A finished call, or `None` while it runs.
fn poll(rx: &Pending) -> Option<Result<Value, String>> {
    match rx.try_recv() {
        Ok(r) => Some(r),
        Err(TryRecvError::Empty) => None,
        Err(TryRecvError::Disconnected) => Some(Err("the call was dropped".into())),
    }
}

/// The request for a picked tool.
fn run_request(ask: &PipeAsk, source: Source, decoded: bool, websocket: bool) -> Value {
    let b64 = |b: &[u8]| {
        String::from_utf8(oxytalon_codec::text::base64_encode(b, false)).unwrap_or_default()
    };
    match source {
        // A selection, or a WebSocket message: the bytes as they are.
        _ if !ask.whole || websocket => json!({"tool": ask.tool, "data": b64(&ask.bytes)}),
        // The editor may show part of a stored message; the daemon has it all.
        Source::Flow {
            id,
            response,
            original,
        } => {
            json!({"tool": ask.tool, "flow": id, "response": response, "original": original})
        }
        _ => json!({"tool": ask.tool, "message": b64(&ask.bytes), "decoded": decoded}),
    }
}

/// The URL of a raw request to a target.
fn url_of(scheme: &str, host: &str, port: u32, raw: &[u8]) -> Option<String> {
    let head = String::from_utf8_lossy(&raw[..raw.len().min(16 * 1024)]);
    let path = if head.starts_with(':') {
        head.lines()
            .find_map(|l| l.strip_prefix(":path:"))?
            .trim()
            .to_string()
    } else {
        head.lines().next()?.split_whitespace().nth(1)?.to_string()
    };
    if path.starts_with("http://") || path.starts_with("https://") {
        return Some(path);
    }
    path.starts_with('/')
        .then(|| format!("{scheme}://{host}:{port}{path}"))
}

/// The output and notes of a `RunPipe` answer, or the tool's error.
fn output_of(v: &Value) -> Result<(Vec<u8>, Vec<String>), String> {
    if let Some(e) = v["error"].as_str() {
        return Err(e.to_string());
    }
    let bytes = match (v["text"].as_str(), v["base64"].as_str()) {
        (Some(t), _) => t.as_bytes().to_vec(),
        (None, Some(b)) => {
            oxytalon_codec::text::base64_decode(b.as_bytes(), false)
                .map_err(|_| "the output is not base64".to_string())?
                .bytes
        }
        _ => Vec::new(),
    };
    let notes = v["notes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    Ok((bytes, notes))
}

impl App {
    /// Once a frame: the menu's tools, the tools picked, and their answers.
    pub(super) fn pipes_update(&mut self, ctx: &egui::Context) {
        let opened = crate::editor::take_pipes_open(ctx);
        let p = &mut self.pipes;
        // No event says that another client changed the tools, so an open
        // menu asks again, at most every few seconds.
        let stale = opened
            && p.asked_at
                .is_none_or(|t| t.elapsed() > Duration::from_secs(5));
        if (!p.asked || stale) && p.get.is_none() && self.backend.is_connected() {
            p.asked = true;
            p.asked_at = Some(Instant::now());
            p.get = Some(self.backend.pipes_json(PipesCall::Get, json!({})));
        }
        if let Some(r) = p.get.as_ref().and_then(poll) {
            p.get = None;
            // An older daemon has no such call: the menu stays empty.
            if let Ok(v) = r {
                p.take(&v, false);
            }
            crate::editor::set_pipes(ctx, Arc::new(p.library()));
        }
        self.pipes_pickup();
        self.pipes_answers();
        self.pipes_window(ctx);
    }

    fn pipes_pickup(&mut self) {
        let flow = |id: Option<i64>, response: bool, original: bool| {
            id.map(|id| Source::Flow {
                id,
                response,
                original,
            })
        };
        let selected = self.selected_flow;
        let fuzzed = self.fuzzer.flow.as_ref().map(|f| f.id);
        let picks = [
            {
                let s = &mut self.flow_view.req;
                (s.view.take_pipe(), flow(selected, false, s.original), 0)
            },
            {
                let s = &mut self.flow_view.resp;
                (s.view.take_pipe(), flow(selected, true, s.original), 0)
            },
            {
                let s = &mut self.fuzzer.flow_view.req;
                (s.view.take_pipe(), flow(fuzzed, false, s.original), 0)
            },
            {
                let s = &mut self.fuzzer.flow_view.resp;
                (s.view.take_pipe(), flow(fuzzed, true, s.original), 0)
            },
            (
                self.replay_sends.view.take_pipe(),
                flow(
                    self.replay_sends.flow(),
                    false,
                    self.replay_sends.as_written(),
                ),
                0,
            ),
            (
                self.response_view.take_pipe(),
                flow(self.response_shown, true, false),
                0,
            ),
            (
                self.held_editor.take_pipe(),
                self.held_selected.map(Source::Held),
                self.held_editor.generation(),
            ),
            (
                self.replay_editor.take_pipe(),
                self.replay_selected.map(Source::Replay),
                self.replay_editor.generation(),
            ),
        ];
        let websocket = self.held_item.as_ref().is_some_and(|i| i.websocket);
        for (ask, source, generation) in picks {
            let (Some(ask), Some(source)) = (ask, source) else {
                continue;
            };
            let held = matches!(source, Source::Held(_));
            let mut req = run_request(&ask, source, held && self.held_decoded, held && websocket);
            if let Some(url) = self.pipe_url(source) {
                req["url"] = json!(url);
            }
            self.pipes.runs.push(Run {
                title: ask.title,
                source,
                range: ask.range,
                generation,
                rx: self.backend.pipes_json(PipesCall::Run, req),
            });
        }
    }

    /// The URL a tool's `{url}` stands for, where this side knows it.
    fn pipe_url(&self, source: Source) -> Option<String> {
        match source {
            Source::Held(_) => self
                .held_item
                .as_ref()
                .filter(|i| i.scheme.starts_with("http") && i.target.starts_with('/'))
                .map(|i| format!("{}://{}:{}{}", i.scheme, i.host, i.port, i.target)),
            Source::Replay(_) => self
                .replay
                .as_ref()
                .and_then(|r| r.session.as_ref()?.target.as_ref())
                .and_then(|t| url_of(&t.scheme, &t.host, t.port, self.replay_editor.bytes())),
            Source::Flow { id, .. } => self
                .detail
                .as_ref()
                .filter(|f| f.id == id)
                .or(self.fuzzer.flow.as_ref().filter(|f| f.id == id))
                .and_then(super::auth::request_url),
        }
    }

    fn pipes_answers(&mut self) {
        let mut done = Vec::new();
        self.pipes.runs.retain(|r| match poll(&r.rx) {
            Some(answer) => {
                done.push((
                    r.title.clone(),
                    r.source,
                    r.range.clone(),
                    r.generation,
                    answer,
                ));
                false
            }
            None => true,
        });
        for (title, source, range, generation, answer) in done {
            let (bytes, mut notes) = match answer.and_then(|v| output_of(&v)) {
                Ok(o) => o,
                Err(e) => {
                    self.pipes.show(title, b"", Vec::new(), Some(e));
                    continue;
                }
            };
            let replay = matches!(source, Source::Replay(_));
            let (editor, current) = match source {
                Source::Held(id) => (
                    &mut self.held_editor,
                    self.held_selected == Some(id) && self.held_item.is_some(),
                ),
                Source::Replay(id) => (&mut self.replay_editor, self.replay_selected == Some(id)),
                Source::Flow { .. } => {
                    self.pipes.show(title, &bytes, notes, None);
                    continue;
                }
            };
            if !current || editor.generation() != generation {
                notes.insert(
                    0,
                    "The message changed while the tool ran, so its output is only shown here."
                        .into(),
                );
            } else if bytes.is_empty() {
                notes.insert(0, "Nothing was replaced.".into());
            } else {
                if replay {
                    // ◀ Back returns to the message as it was.
                    self.replay_versions.snapshot(editor.bytes());
                }
                let whole = range == (0..editor.bytes().len());
                editor.replace(range, &bytes);
                if whole {
                    // Left selected, all of it would be the next tool's input
                    // instead of the part that tool takes.
                    editor.select(0..0);
                }
                if replay {
                    self.replay_versions.snapshot(editor.bytes());
                }
                continue;
            }
            self.pipes.show(title, &bytes, notes, None);
        }
    }

    fn pipes_window(&mut self, ctx: &egui::Context) {
        let p = &mut self.pipes;
        if !p.runs.is_empty() {
            egui::Area::new(egui::Id::unique("pipes-running"))
                .anchor(egui::Align2::RIGHT_BOTTOM, [-16.0, -16.0])
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        for r in &p.runs {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(format!("{} is running", r.title));
                            });
                        }
                    });
                });
        }
        let Some(s) = &mut p.shown else { return };
        let mut open = true;
        let mut close = false;
        egui::Window::new("External tool")
            .open(&mut open)
            .collapsible(false)
            .default_size([640.0, 420.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&s.title).strong());
                    if s.error.is_none() && ui.button("Copy output").clicked() {
                        ui.ctx()
                            .copy_text(String::from_utf8_lossy(s.view.bytes()).into_owned());
                    }
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                });
                for n in &s.notes {
                    ui.label(RichText::new(n).color(AMBER));
                }
                match &s.error {
                    Some(e) => {
                        ui.label(RichText::new(e).color(RED));
                    }
                    None => {
                        s.view.show(ui);
                    }
                }
            });
        if !open || close {
            p.shown = None;
        }
    }

    /// The External tools section of Proxy > Settings.
    pub(super) fn pipes_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("External tools");
        ui.label(
            RichText::new(
                "Command-line programs a message can be piped through (like Burp's Piper): \
                 right-click a message and pick Pipe through. In Replay and Intercept the output \
                 replaces the selection, or the tool's part of the message with its length \
                 corrected; elsewhere it opens in a window. A workflow runs one with a pipe step.",
            )
            .weak(),
        );
        let p = &mut self.pipes;
        if let Some((switch, r)) = p.set.as_ref().and_then(|(s, rx)| Some((*s, poll(rx)?))) {
            p.set = None;
            match r {
                Ok(v) => {
                    p.take(&v, !switch);
                    p.status = Some((
                        true,
                        match (switch, p.allowed) {
                            (false, _) => "saved",
                            (true, true) => "external tools allowed",
                            (true, false) => "external tools switched off",
                        }
                        .into(),
                    ));
                    crate::editor::set_pipes(ui.ctx(), Arc::new(p.library()));
                }
                Err(e) => p.status = Some((false, e)),
            }
        }
        if let Some(r) = p.test.as_ref().and_then(poll) {
            p.test = None;
            match r.and_then(|v| output_of(&v)) {
                Ok((bytes, notes)) => p.show("Test".into(), &bytes, notes, None),
                Err(e) => p.show("Test".into(), b"", Vec::new(), Some(e)),
            }
        }
        let busy = p.set.is_some();
        let mut send: Option<(bool, Value)> = None;

        ui.horizontal_wrapped(|ui| {
            if p.allowed {
                ui.label(RichText::new("Running external tools: allowed").color(AMBER))
                    .on_hover_text(
                        "They run on the daemon's host with your rights. Agents never run them.",
                    );
                if ui
                    .add_enabled(!busy, egui::Button::new("Switch off"))
                    .clicked()
                {
                    send = Some((true, json!({"allow": false})));
                }
            } else {
                ui.label(RichText::new("Running external tools: off").weak());
                let label = if p.confirm {
                    "Click again to allow"
                } else {
                    "Allow external tools…"
                };
                if ui
                    .add_enabled(!busy, egui::Button::new(label))
                    .on_hover_text(
                        "Lets you run the tools below on the daemon's host. Only you can switch \
                         this; agents never run them.",
                    )
                    .clicked()
                {
                    if p.confirm {
                        send = Some((true, json!({"allow": true})));
                    }
                    p.confirm = !p.confirm;
                }
            }
        });

        let dirty = p.dirty();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(dirty && !busy, egui::Button::new("Save tools"))
                .clicked()
            {
                let tools: Vec<Value> = p.draft.iter().map(ToolDraft::to_json).collect();
                send = Some((false, json!({"tools": tools})));
            }
            if ui.add_enabled(dirty, egui::Button::new("Revert")).clicked() {
                p.draft = p.saved.clone();
                p.selected = None;
                p.status = None;
            }
            if ui.button("Add tool").clicked() {
                p.draft.push(ToolDraft::new_in(&p.draft));
                p.selected = Some(p.draft.len() - 1);
            }
            if dirty {
                ui.label(RichText::new("unsaved changes").color(AMBER));
            }
            if let Some((ok, m)) = &p.status {
                ui.label(RichText::new(m).color(if *ok {
                    ui.visuals().weak_text_color()
                } else {
                    RED
                }));
            }
        });

        let mut remove = None;
        egui::Grid::new("pipes-list")
            .num_columns(5)
            .striped(true)
            .show(ui, |ui| {
                for (i, t) in p.draft.iter_mut().enumerate() {
                    ui.checkbox(&mut t.enabled, "")
                        .on_hover_text("In the menu, and usable by workflows");
                    let sel = p.selected == Some(i);
                    if ui
                        .selectable_label(sel, RichText::new(&t.title).strong())
                        .clicked()
                    {
                        p.selected = (!sel).then_some(i);
                    }
                    ui.label(RichText::new(&t.id).monospace().weak());
                    ui.label(RichText::new(t.runs().replace('\n', " ")).weak());
                    if ui.small_button("Remove").clicked() {
                        remove = Some(i);
                    }
                    ui.end_row();
                }
            });
        if let Some(i) = remove {
            p.draft.remove(i);
            p.selected = None;
        }

        if let Some(i) = p.selected
            && let Some(t) = p.draft.get_mut(i)
        {
            ui.add_space(crate::panes::z(6.0));
            egui::Frame::group(ui.style()).show(ui, |ui| {
                tool_form(ui, i, t);
                ui.horizontal(|ui| {
                    ui.label("Try it on flow");
                    ui.add(
                        egui::TextEdit::singleline(&mut p.test_flow)
                            .hint_text("id")
                            .desired_width(crate::panes::z(70.0)),
                    );
                    ui.checkbox(&mut p.test_response, "its response");
                    let flow = p.test_flow.trim().parse::<i64>().ok();
                    if ui
                        .add_enabled(
                            flow.is_some() && p.allowed && p.test.is_none(),
                            egui::Button::new("Run"),
                        )
                        .on_disabled_hover_text(
                            "Give a flow's id, and allow external tools above first",
                        )
                        .clicked()
                    {
                        p.test = Some(self.backend.pipes_json(
                            PipesCall::Run,
                            json!({"draft": t.to_json(), "flow": flow, "response": p.test_response}),
                        ));
                    }
                });
            });
        }
        if let Some((switch, req)) = send {
            p.status = None;
            p.set = Some((switch, self.backend.pipes_json(PipesCall::Set, req)));
        }
    }
}

/// The form of one tool.
fn tool_form(ui: &mut egui::Ui, i: usize, t: &mut ToolDraft) {
    egui::Grid::new(("pipe-form", i))
        .num_columns(2)
        .show(ui, |ui| {
            ui.label("Title");
            ui.text_edit_singleline(&mut t.title);
            ui.end_row();
            ui.label("Id");
            ui.add(egui::TextEdit::singleline(&mut t.id).hint_text("a-z, 0-9 and -"));
            ui.end_row();
            ui.label("Runs");
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.radio_value(&mut t.shell, false, "A program");
                    ui.radio_value(&mut t.shell, true, "A shell command");
                });
                let (text, hint, rows) = if t.shell {
                    (&mut t.command, "sort | uniq -c", 1)
                } else {
                    (&mut t.args, "jq\n.data", 3)
                };
                ui.add(
                    egui::TextEdit::multiline(text)
                        .hint_text(hint)
                        .desired_rows(rows)
                        .desired_width(crate::panes::z(420.0))
                        .font(egui::TextStyle::Monospace),
                );
                ui.label(
                    RichText::new(if t.shell {
                        "Run by the daemon host's shell; the input is on standard input."
                    } else {
                        "The program, then one argument per line; no shell and no quoting. The \
                         input is on standard input, or in a temporary file where an argument \
                         says {file}. {url} is the message's URL."
                    })
                    .small()
                    .weak(),
                );
            });
            ui.end_row();
            ui.label("Gets");
            ui.horizontal(|ui| {
                for (k, l) in PARTS {
                    ui.radio_value(&mut t.part, k.to_string(), l);
                }
            })
            .response
            .on_hover_text("Of a whole message; a selection is given as it is");
            ui.end_row();
            ui.label("Stop after");
            ui.add(
                egui::DragValue::new(&mut t.timeout_s)
                    .range(1..=120)
                    .suffix(" s"),
            );
            ui.end_row();
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(whole: bool) -> PipeAsk {
        PipeAsk {
            tool: "jq".into(),
            title: "jq".into(),
            bytes: b"abc".to_vec(),
            range: 0..3,
            whole,
        }
    }

    #[test]
    fn drafts_keep_the_daemons_definition() {
        for v in [
            json!({"id": "jq", "title": "jq", "enabled": true, "part": "message",
                "timeout_s": 30, "args": ["jq", "--arg", "a b", "."]}),
            json!({"id": "up", "title": "Up", "enabled": false, "part": "body",
                "timeout_s": 10, "command": "tr a-z A-Z | rev"}),
        ] {
            assert_eq!(ToolDraft::from_json(&v).to_json(), v);
        }
        let a = ToolDraft::new_in(&[]);
        assert_ne!(ToolDraft::new_in(std::slice::from_ref(&a)).id, a.id);
    }

    #[test]
    fn a_refresh_keeps_an_unsaved_draft() {
        let v =
            |t: &str| json!({"allowed": true, "tools": [{"id": "a", "title": t, "args": ["x"]}]});
        let mut p = Pipes::default();
        p.take(&v("one"), false);
        assert_eq!(p.draft[0].title, "one");
        p.draft[0].title = "mine".into();
        p.take(&v("two"), false);
        assert_eq!(p.draft[0].title, "mine");
        assert_eq!(p.library().tools[0].title, "two");
        p.take(&v("mine"), true);
        assert_eq!(p.draft, p.saved);
    }

    #[test]
    fn requests_name_the_bytes_or_the_flow() {
        let flow = Source::Flow {
            id: 7,
            response: true,
            original: false,
        };
        assert_eq!(
            run_request(&ask(true), flow, false, false),
            json!({"tool": "jq", "flow": 7, "response": true, "original": false})
        );
        assert_eq!(
            run_request(&ask(false), flow, false, false),
            json!({"tool": "jq", "data": "YWJj"})
        );
        assert_eq!(
            run_request(&ask(true), Source::Held(1), true, false),
            json!({"tool": "jq", "message": "YWJj", "decoded": true})
        );
        assert_eq!(
            run_request(&ask(true), Source::Held(1), false, true),
            json!({"tool": "jq", "data": "YWJj"})
        );
    }

    #[test]
    fn urls_come_from_the_request_line_or_path() {
        let u = |raw: &str| url_of("https", "a.test", 443, raw.as_bytes());
        assert_eq!(
            u("GET /x?q=1 HTTP/1.1\r\n\r\n").unwrap(),
            "https://a.test:443/x?q=1"
        );
        assert_eq!(
            u(":method: GET\r\n:path: /y\r\n\r\n").unwrap(),
            "https://a.test:443/y"
        );
        assert_eq!(u("OPTIONS * HTTP/1.1\r\n\r\n"), None);
        assert_eq!(u(""), None);
    }

    #[test]
    fn answers_are_read() {
        let ok = json!({"state": "ok", "text": "é", "notes": ["n"]});
        assert_eq!(
            output_of(&ok).unwrap(),
            ("é".as_bytes().to_vec(), vec!["n".to_string()])
        );
        let bin = json!({"state": "ok", "base64": "/wA=", "notes": []});
        assert_eq!(output_of(&bin).unwrap().0, [255, 0]);
        let e = json!({"state": "error", "error": "exit 1", "notes": []});
        assert_eq!(output_of(&e).unwrap_err(), "exit 1");
    }
}
