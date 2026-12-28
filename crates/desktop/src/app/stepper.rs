//! The Stepper view: requests sent one after the other, each able to use
//! values read from the answers before it. A chain is a saved workflow
//! (`crate::stepper` reads and writes it), so it is run, checked and
//! limited by the daemon like any other; this only edits and shows it.

use std::sync::mpsc::{Receiver, TryRecvError};

use egui::RichText;
use serde_json::{Value, json};

use super::{AMBER, App, BLUE, GREEN, RED, View};
use crate::client::{StepperCall, TimedAnswer};
use crate::editor::{ByteEditor, Panes};
use crate::panes::{Pane, z};
use crate::stepper::{Chain, Outcome, Place, Read};
use crate::theme::MessagePane;

/// Answer bytes shown.
const MAX_ANSWER: u32 = 2 * 1024 * 1024;

type Reply<T> = Option<Receiver<Result<T, String>>>;

/// A saved workflow, for the picker.
struct Saved {
    name: String,
    definition: Value,
    /// Why this view cannot edit it.
    other: Option<String>,
}

/// What waits until the person agrees to lose their changes.
#[derive(Debug, Clone, PartialEq)]
enum Leave {
    New,
    Open(String),
}

pub(super) struct StepperUi {
    list: Vec<Saved>,
    asked: bool,
    /// Open the chain again when the list is there: somebody changed it.
    reopen: bool,
    chain: Chain,
    /// The chain as last opened or saved.
    clean: Chain,
    /// The saved workflow being edited.
    opened: Option<String>,
    selected: usize,
    request: ByteEditor,
    /// The step (its id) and the generation of the text in the editor.
    loaded: Option<(String, u64)>,
    /// The request holds bytes that are not UTF-8.
    binary: bool,
    answer: ByteEditor,
    /// The flow whose answer is shown or asked for, and how long it took.
    answer_flow: Option<i64>,
    answer_ms: Option<i64>,
    outcome: Option<Outcome>,
    /// A value's name being typed: step, read, text.
    naming: Option<(usize, usize, String)>,
    leave: Option<Leave>,
    /// The name whose workflow a second Save replaces.
    replace: Option<String>,
    delete: bool,
    error: Option<String>,
    notes: Vec<String>,
    list_rx: Reply<Value>,
    save_rx: Reply<Value>,
    delete_rx: Reply<Value>,
    run_rx: Reply<Value>,
    flows_rx: Reply<Value>,
    /// With the step the value is for.
    reading_rx: Option<(String, Receiver<Result<Value, String>>)>,
    answer_rx: Reply<TimedAnswer>,
}

/// The first `max` characters of a value, for a line.
fn cut(v: &str, max: usize) -> String {
    match v.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &v[..at]),
        None => v.into(),
    }
}

/// A name as typed, with `-` for what a workflow's name may not hold.
fn name_chars(typed: &str) -> String {
    typed
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-' => c,
            _ => '-',
        })
        .collect()
}

/// Three panes stand side by side here, so the editors leave the hex out.
fn text_only(mut e: ByteEditor) -> ByteEditor {
    e.panes = Panes::Text;
    e
}

impl Default for StepperUi {
    fn default() -> StepperUi {
        StepperUi {
            list: Vec::new(),
            asked: false,
            reopen: false,
            chain: Chain::default(),
            clean: Chain::default(),
            opened: None,
            selected: 0,
            request: text_only(
                ByteEditor::new("stepper-request", false)
                    .with_pane(MessagePane::Request)
                    .with_decoder_button()
                    .with_method_change(),
            ),
            loaded: None,
            binary: false,
            answer: text_only(
                ByteEditor::new("stepper-answer", true)
                    .with_pane(MessagePane::Response)
                    .with_decoder_button(),
            ),
            answer_flow: None,
            answer_ms: None,
            outcome: None,
            naming: None,
            leave: None,
            replace: None,
            delete: false,
            error: None,
            notes: Vec::new(),
            list_rx: None,
            save_rx: None,
            delete_rx: None,
            run_rx: None,
            flows_rx: None,
            reading_rx: None,
            answer_rx: None,
        }
    }
}

/// The answer to a call, once it is there.
fn take<T>(rx: &mut Reply<T>) -> Option<Result<T, String>> {
    let r = match rx.as_ref()?.try_recv() {
        Ok(r) => r,
        Err(TryRecvError::Empty) => return None,
        Err(TryRecvError::Disconnected) => Err("the call was dropped".into()),
    };
    *rx = None;
    Some(r)
}

/// The saved workflows, those that are chains first.
fn saved(v: &Value) -> Vec<Saved> {
    let mut list: Vec<Saved> = v
        .as_array()
        .into_iter()
        .flatten()
        .map(|w| Saved {
            name: w["name"].as_str().unwrap_or_default().into(),
            definition: w["definition"].clone(),
            other: Chain::from_definition(&w["definition"]).err(),
        })
        .collect();
    list.sort_by(|a, b| (a.other.is_some(), &a.name).cmp(&(b.other.is_some(), &b.name)));
    list
}

impl StepperUi {
    /// The saved chain that is open.
    pub(super) fn opened(&self) -> Option<&str> {
        self.opened.as_deref()
    }

    pub(super) fn unsaved(&self) -> bool {
        self.dirty()
    }

    pub(super) fn drop_edits(&mut self) {
        self.chain = self.clean.clone();
        self.selected = 0;
    }

    /// Read the open chain again and show it as it is saved.
    pub(super) fn open_again(&mut self) {
        self.reopen = true;
        self.asked = false;
    }

    fn dirty(&self) -> bool {
        self.chain != self.clean
    }

    /// Show another chain, unchanged.
    fn open(&mut self, chain: Chain, opened: Option<String>) {
        self.clean = chain.clone();
        self.chain = chain;
        self.opened = opened;
        self.selected = 0;
        self.outcome = None;
        self.notes.clear();
        self.error = None;
        self.changed_steps();
        self.show_answer(None);
    }

    /// The steps changed under the editor: load the selected one again.
    fn changed_steps(&mut self) {
        self.loaded = None;
        self.naming = None;
        self.replace = None;
        self.delete = false;
        self.selected = self.selected.min(self.chain.steps.len().saturating_sub(1));
    }

    /// Take step `i` out of the chain; the last one leaves it empty.
    fn remove(&mut self, i: usize) {
        if i < self.chain.steps.len() {
            self.chain.steps.remove(i);
        }
        self.changed_steps();
    }

    fn leave_to(&mut self, to: Leave) {
        if self.dirty() && !self.chain.steps.is_empty() {
            self.leave = Some(to);
        } else {
            self.go(to);
        }
    }

    fn go(&mut self, to: Leave) {
        self.leave = None;
        match to {
            Leave::New => self.open(Chain::default(), None),
            Leave::Open(name) => {
                let Some(s) = self.list.iter().find(|s| s.name == name) else {
                    return;
                };
                match Chain::from_definition(&s.definition) {
                    Ok(c) => self.open(c, Some(name)),
                    Err(e) => self.error = Some(e),
                }
            }
        }
    }

    /// Show a flow's answer (`None`: nothing).
    fn show_answer(&mut self, flow: Option<i64>) {
        self.answer_flow = flow;
        self.answer_ms = None;
        self.answer_rx = None;
        self.answer.set(Vec::new());
    }

    /// Take the editor's text into the selected step, or the step's text
    /// into the editor when another step is shown.
    fn sync_request(&mut self) {
        let Some(step) = self.chain.steps.get_mut(self.selected) else {
            self.loaded = None;
            return;
        };
        match &self.loaded {
            Some((id, generation)) if *id == step.id => {
                if *generation != self.request.generation() {
                    let text = String::from_utf8_lossy(self.request.bytes());
                    self.binary = matches!(text, std::borrow::Cow::Owned(_));
                    step.request = text.into_owned();
                    self.loaded = Some((step.id.clone(), self.request.generation()));
                }
            }
            _ => {
                self.request.set(step.request.clone().into_bytes());
                self.binary = false;
                self.loaded = Some((step.id.clone(), self.request.generation()));
            }
        }
    }

    fn busy(&self) -> bool {
        self.list_rx.is_some()
            || self.save_rx.is_some()
            || self.delete_rx.is_some()
            || self.run_rx.is_some()
            || self.flows_rx.is_some()
            || self.reading_rx.is_some()
            || self.answer_rx.is_some()
    }
}

impl App {
    /// Add captured requests to the chain, in the order they were captured,
    /// and open the view.
    pub(super) fn stepper_from_flows(&mut self, ids: &[i64]) {
        let mut flows = ids.to_vec();
        flows.sort_unstable();
        self.view = View::Stepper;
        self.stepper.flows_rx = Some(
            self.backend
                .stepper(StepperCall::FromFlows, json!({ "flows": flows })),
        );
    }

    /// The project was closed or another one opened.
    pub(super) fn stepper_reset(&mut self) {
        self.stepper = StepperUi::default();
    }

    fn stepper_poll(&mut self) {
        let s = &mut self.stepper;
        if let Some(r) = take(&mut s.list_rx) {
            match r {
                Ok(v) => {
                    s.list = saved(&v);
                    if std::mem::take(&mut s.reopen)
                        && let Some(name) = s.opened.clone()
                    {
                        s.go(Leave::Open(name));
                    }
                }
                Err(e) => s.error = Some(e),
            }
        }
        if let Some(r) = take(&mut s.save_rx) {
            match r {
                Ok(v) => {
                    // What was sent is what is saved, also when typing went on.
                    if let Ok(c) = Chain::from_definition(&v["definition"]) {
                        if s.chain.definition() == c.definition() {
                            s.clean = s.chain.clone();
                        } else {
                            s.clean = c;
                        }
                    }
                    s.opened = v["name"].as_str().map(str::to_string);
                    s.asked = false;
                    self.backend.workflow_list();
                }
                Err(e) => s.error = Some(e),
            }
        }
        if let Some(r) = take(&mut s.delete_rx) {
            match r {
                Ok(_) => {
                    s.open(Chain::default(), None);
                    s.asked = false;
                    self.backend.workflow_list();
                }
                Err(e) => s.error = Some(e),
            }
        }
        if let Some(r) = take(&mut s.flows_rx) {
            match r {
                Ok(v) => match Chain::from_definition(&v["workflow"]) {
                    Ok(mut c) => {
                        if s.chain.steps.is_empty() && s.chain.name.is_empty() {
                            // The daemon's name for a chain without one.
                            let taken = |n: &str| s.list.iter().any(|w| w.name == n);
                            c.name = (1..)
                                .map(|n| format!("chain-{n}"))
                                .find(|n| !taken(n))
                                .unwrap_or_default();
                        }
                        let at = s.chain.steps.len();
                        s.chain.append(c);
                        s.selected = at;
                        s.changed_steps();
                        s.show_answer(None);
                        s.notes = v["notes"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|n| n.as_str().map(str::to_string))
                            .collect();
                    }
                    Err(e) => s.error = Some(e),
                },
                Err(e) => s.error = Some(e),
            }
        }
        if let Some(r) = take(&mut s.run_rx) {
            match r {
                Ok(v) => {
                    s.outcome = Some(Outcome::from_run(&v));
                    s.show_answer(None);
                }
                Err(e) => s.error = Some(e),
            }
        }
        if let Some((step, rx)) = s.reading_rx.take() {
            let mut rx = Some(rx);
            match take(&mut rx) {
                None => s.reading_rx = rx.map(|rx| (step, rx)),
                Some(Ok(v)) => {
                    if let Some(mut read) = Read::from_step(&v["extract"]) {
                        read.var = s.chain.free_var(v["name"].as_str().unwrap_or("value"));
                        s.notes = vec![format!(
                            "{} is read from {}. Put {{{{{}}}}} in a later request to use it.{}",
                            read.var,
                            v["place"].as_str().unwrap_or("the answer"),
                            read.var,
                            if v["url_encoded"] == true {
                                " It is URL-encoded in the answer."
                            } else {
                                ""
                            }
                        )];
                        if let Some(st) = s.chain.steps.iter_mut().find(|x| x.id == step) {
                            st.reads.push(read);
                        }
                    }
                }
                Some(Err(e)) => s.error = Some(e),
            }
        }
        if let Some(r) = take(&mut s.answer_rx) {
            match r {
                Ok((bytes, ms)) => {
                    s.answer.set(bytes);
                    s.answer_ms = ms;
                }
                Err(e) => s.error = Some(e),
            }
        }
    }

    pub(super) fn stepper_view(&mut self, ui: &mut egui::Ui) {
        self.stepper_poll();
        if !self.stepper.asked && self.backend.is_connected() {
            self.stepper.asked = true;
            self.stepper.list_rx = Some(self.backend.stepper(StepperCall::List, json!({})));
        }
        self.stepper.sync_request();
        // The answer of the selected step's last request.
        let s = &mut self.stepper;
        let flow = s
            .chain
            .steps
            .get(s.selected)
            .and_then(|st| s.outcome.as_ref()?.sent(&st.id)?.flow);
        if flow != s.answer_flow {
            s.show_answer(flow);
            if let Some(id) = flow {
                s.answer_rx = Some(self.backend.answer_polled(id, MAX_ANSWER));
            }
        }

        self.stepper_bar(ui);
        ui.separator();
        if self.stepper.chain.steps.is_empty() {
            self.stepper_empty(ui);
            return;
        }
        Pane::left("stepper-steps")
            .resizable(true)
            .default_size(270.0)
            .min_size(150.0)
            .show(ui, |ui| self.stepper_steps(ui));
        if self.stepper.chain.steps.is_empty() {
            // The last step was just removed: there is no request and no
            // answer to draw beside the list any more.
            ui.ctx().request_repaint();
            return;
        }
        let w = ui.available_width();
        Pane::right("stepper-answer")
            .resizable(true)
            .default_size(w * 0.5)
            .min_size(220.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                self.stepper_answer(ui);
            });
        crate::panes::rest(ui, "stepper-answer", false, |ui| {
            super::flow_view::beside_pane(ui).show(ui, |ui| self.stepper_request(ui));
        });
        self.stepper.sync_request();
        if self.stepper.busy() {
            // The answers wake the window; this covers one that got lost.
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(500));
        }
    }

    fn stepper_empty(&mut self, ui: &mut egui::Ui) {
        ui.add_space(z(8.0));
        ui.label("Send requests one after the other, and use a value from one answer in the next request: a CSRF token, an id, a login's token.");
        ui.label(
            RichText::new(
                "In History, select the requests in order, right-click and choose Send to Stepper. Values that one answer gives and a later request uses are linked for you.",
            )
            .weak(),
        );
        ui.add_space(z(6.0));
        if ui.button("Start with an empty request").clicked() {
            self.stepper_add();
        }
    }

    fn stepper_add(&mut self) {
        let s = &mut self.stepper;
        let target = s
            .chain
            .steps
            .last()
            .map_or("https://", |l| l.target.as_str())
            .to_string();
        let host = target
            .split_once("://")
            .map_or("", |(_, h)| h)
            .trim_end_matches('/')
            .to_string();
        s.selected = s
            .chain
            .add(&target, &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        s.changed_steps();
    }

    /// Run the first `count` steps.
    fn stepper_run(&mut self, count: usize) {
        let s = &mut self.stepper;
        let mut def = s.chain.part(count);
        if s.chain.name.trim().is_empty() {
            def["name"] = json!("chain");
        }
        s.error = None;
        s.notes.clear();
        s.run_rx = Some(
            self.backend
                .stepper(StepperCall::Run, json!({ "definition": def })),
        );
    }

    fn stepper_save(&mut self) {
        let s = &mut self.stepper;
        let name = s.chain.name.trim().to_string();
        s.error = None;
        if name.is_empty() {
            s.error = Some("Give the chain a name first.".into());
            return;
        }
        // A save replaces the workflow of that name, whoever made it.
        if s.opened.as_ref() != Some(&name)
            && s.list.iter().any(|w| w.name == name)
            && s.replace.as_ref() != Some(&name)
        {
            s.replace = Some(name);
            return;
        }
        s.replace = None;
        s.save_rx = Some(
            self.backend
                .stepper(StepperCall::Save, s.chain.definition()),
        );
    }

    fn stepper_bar(&mut self, ui: &mut egui::Ui) {
        let running = self.stepper.run_rx.is_some();
        let (mut run, mut save, mut show) = (None, false, None);
        ui.horizontal_wrapped(|ui| {
            let s = &mut self.stepper;
            let mut pick = None;
            egui::ComboBox::from_id_salt("stepper-chains")
                .selected_text(s.opened.as_deref().unwrap_or("Open a chain…"))
                .width(z(170.0))
                .show_ui(ui, |ui| {
                    if s.list.iter().all(|w| w.other.is_some()) {
                        ui.label(RichText::new("No saved chain yet.").weak());
                    }
                    for w in &s.list {
                        let on = s.opened.as_ref() == Some(&w.name);
                        match &w.other {
                            None => {
                                if ui.selectable_label(on, &w.name).clicked() {
                                    pick = Some(w.name.clone());
                                }
                            }
                            Some(why) => {
                                if ui
                                    .selectable_label(
                                        false,
                                        RichText::new(format!("{} (workflow)", w.name)).weak(),
                                    )
                                    .on_hover_text(format!(
                                        "Opens in Workflows, because {why}. Stepper edits plain chains: requests and the values read from their answers."
                                    ))
                                    .clicked()
                                {
                                    show = Some(w.name.clone());
                                }
                            }
                        }
                    }
                });
            if let Some(name) = pick {
                s.leave_to(Leave::Open(name));
            }
            if ui.button("New").clicked() {
                s.leave_to(Leave::New);
            }
            ui.separator();
            ui.label("Name");
            let typed = ui.add(
                egui::TextEdit::singleline(&mut s.chain.name)
                    .desired_width(z(150.0))
                    .char_limit(64)
                    .hint_text("login"),
            );
            if typed.changed() {
                s.chain.name = name_chars(&s.chain.name);
            }
            let some = !s.chain.steps.is_empty();
            let dirty = s.dirty();
            if ui
                .add_enabled(
                    some && dirty && s.save_rx.is_none(),
                    egui::Button::new("Save"),
                )
                .on_hover_text("Saved as a workflow: it also runs from Workflows, right-click menus, triggers, the CLI and by agents within your policy")
                .clicked()
            {
                save = true;
            }
            if let Some(name) = s.opened.clone() {
                let text = if s.delete { "Really delete?" } else { "Delete" };
                if ui.button(text).clicked() {
                    if s.delete {
                        s.delete = false;
                        s.delete_rx = Some(
                            self.backend
                                .stepper(StepperCall::Delete, json!({ "name": name })),
                        );
                    } else {
                        s.delete = true;
                    }
                }
                if ui
                    .add_enabled(!dirty, egui::Button::new("Open in Workflows"))
                    .on_hover_text("Edit it as a graph: conditions, loops, findings, other tools")
                    .on_disabled_hover_text("Save your changes first")
                    .clicked()
                {
                    show = Some(name);
                }
            }
            ui.separator();
            let ready = some && !running;
            if ui
                .add_enabled(ready, egui::Button::new(RichText::new("▶ Run all").strong()))
                .on_hover_text("Send every request in order")
                .clicked()
            {
                run = Some(s.chain.steps.len());
            }
            if ui
                .add_enabled(ready, egui::Button::new("Run to here"))
                .on_hover_text("Send the requests up to and including the selected one")
                .clicked()
            {
                run = Some(s.selected + 1);
            }
            ui.checkbox(&mut s.chain.cookies, "Keep cookies")
                .on_hover_text("Cookies an answer sets go into the later requests. Every run starts without any.");
            if running {
                ui.spinner();
                ui.label("running…")
                    .on_hover_text("The run is a job: the Dashboard can cancel it");
            }
        });
        if let Some(n) = run {
            self.stepper_run(n);
        }
        if save {
            self.stepper_save();
        }
        if let Some(name) = show {
            self.open_workflow(&name);
        }
        let s = &mut self.stepper;
        if let Some(to) = s.leave.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("This chain has unsaved changes.").color(AMBER));
                if ui.button("Discard them").clicked() {
                    s.go(to);
                }
                if ui.button("Keep editing").clicked() {
                    s.leave = None;
                }
            });
        }
        if let Some(name) = s.replace.clone() {
            let mut yes = false;
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("A workflow named {name:?} exists already."))
                        .color(AMBER),
                );
                yes = ui.button("Replace it").clicked();
                if ui.button("Cancel").clicked() {
                    s.replace = None;
                }
            });
            // Another name typed meanwhile is asked about on its own.
            if yes {
                self.stepper_save();
            }
        }
        let s = &mut self.stepper;
        if let Some(e) = s.error.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(e).color(RED));
                if ui.small_button("✕").clicked() {
                    s.error = None;
                }
            });
        }
        if let Some((step, why)) = s.outcome.as_ref().and_then(|o| o.ended.as_ref()) {
            let at = s.chain.steps.iter().position(|x| x.id == *step);
            let text = match at {
                Some(i) => format!("Stopped at request {}: {why}", i + 1),
                None => format!("Stopped: {why}"),
            };
            ui.label(RichText::new(text).color(RED));
        }
        if !s.notes.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(s.notes.join("\n")).weak());
                if ui.small_button("✕").clicked() {
                    s.notes.clear();
                }
            });
        }
    }

    fn stepper_steps(&mut self, ui: &mut egui::Ui) {
        let mut add = false;
        let s = &mut self.stepper;
        let n = s.chain.steps.len();
        let i = s.selected;
        ui.horizontal_wrapped(|ui| {
            add = ui
                .button("+ Add")
                .on_hover_text("Add an empty request at the end")
                .clicked();
            let mut changed = false;
            if ui
                .add_enabled(i > 0, egui::Button::new("⏶"))
                .on_hover_text("Send it earlier")
                .clicked()
            {
                s.chain.steps.swap(i, i - 1);
                s.selected = i - 1;
                changed = true;
            }
            if ui
                .add_enabled(i + 1 < n, egui::Button::new("⏷"))
                .on_hover_text("Send it later")
                .clicked()
            {
                s.chain.steps.swap(i, i + 1);
                s.selected = i + 1;
                changed = true;
            }
            if ui
                .button("Copy")
                .on_hover_text("Add a copy after it")
                .clicked()
            {
                s.chain.duplicate(i);
                s.selected = i + 1;
                changed = true;
            }
            if ui
                .button("Remove")
                .on_hover_text("Remove it from the chain")
                .clicked()
            {
                s.remove(i);
            }
            if changed {
                s.changed_steps();
            }
        });
        ui.separator();
        let keys = crate::nav::ListNav::begin(ui, 0..s.chain.steps.len(), Some(s.selected));
        let mut pick = keys.pick;
        egui::ScrollArea::vertical()
            .id_salt("stepper-rows")
            .auto_shrink(false)
            .show(ui, |ui| {
                for (k, st) in s.chain.steps.iter().enumerate() {
                    let r = ui
                        .add(
                            egui::Button::selectable(
                                k == s.selected,
                                format!("{}  {}", k + 1, st.title()),
                            )
                            .truncate(),
                        )
                        .on_hover_text(format!("{}\n{}", st.target, st.title()));
                    keys.row(k, &r);
                    if r.clicked() {
                        pick = Some(k);
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(z(16.0));
                        if let Some(sent) = s.outcome.as_ref().and_then(|o| o.sent(&st.id)) {
                            let (text, color) = match (&sent.error, sent.status) {
                                (Some(e), _) => (e.clone(), RED),
                                (None, Some(c)) => (
                                    c.to_string(),
                                    super::status_color(
                                        Some(c.into()),
                                        false,
                                        ui.visuals().text_color(),
                                    ),
                                ),
                                (None, None) => ("no answer".into(), RED),
                            };
                            ui.label(RichText::new(text).small().color(color));
                        }
                        let problems = s.chain.problems(k);
                        if !problems.is_empty() {
                            ui.label(RichText::new("⚠").small().color(AMBER))
                                .on_hover_text(problems.join("\n"));
                        }
                        for r in &st.reads {
                            ui.label(RichText::new(format!("→ {}", r.var)).small().color(BLUE))
                                .on_hover_text("A value read from this answer");
                        }
                    });
                    ui.add_space(z(4.0));
                }
            });
        if let Some(k) = pick
            && k != s.selected
        {
            s.selected = k;
            s.naming = None;
        }
        if add {
            self.stepper_add();
        }
    }

    fn stepper_request(&mut self, ui: &mut egui::Ui) {
        self.ensure_payload_library();
        let library = self.payload_library.clone();
        let s = &mut self.stepper;
        let i = s.selected;
        let mut insert = None;
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("Request {}", i + 1));
            if let Some(st) = s.chain.steps.get_mut(i) {
                ui.add(
                    egui::TextEdit::singleline(&mut st.target)
                        .desired_width(z(220.0))
                        .hint_text("https://example.com"),
                )
                .on_hover_text("Where it is sent: scheme, host and port");
            }
            let values = s.chain.values_before(i);
            ui.add_enabled_ui(!values.is_empty(), |ui| {
                ui.menu_button("Insert value ▾", |ui| {
                    for v in &values {
                        ui.menu_button(*v, |ui| {
                            for (label, text) in [
                                ("As it is", format!("{{{{{v}}}}}")),
                                ("URL-encoded", format!("{{{{{v}|url}}}}")),
                                ("Base64", format!("{{{{{v}|base64}}}}")),
                            ] {
                                if ui.button(label).on_hover_text(&text).clicked() {
                                    insert = Some(text);
                                    ui.close();
                                }
                            }
                        });
                    }
                })
                .response
                .on_hover_text("Put a value read from an earlier answer at the cursor, or in place of the selection")
                .on_disabled_hover_text("No earlier answer gives a value yet: run to a request before this one, select the value in its answer and click Use selection as value");
            });
        });
        for p in s.chain.problems(i) {
            ui.label(RichText::new(p).small().color(AMBER));
        }
        if s.binary {
            ui.label(
                RichText::new(
                    "A chain holds text: bytes that are not UTF-8 are replaced when it is sent.",
                )
                .small()
                .color(RED),
            );
        }
        if let Some(text) = insert {
            let at = s.request.selection();
            s.request.replace(at, text.as_bytes());
        }
        s.request.set_payloads(library);
        s.request.show(ui);
    }

    fn stepper_answer(&mut self, ui: &mut egui::Ui) {
        let s = &mut self.stepper;
        let i = s.selected;
        let mut history = None;
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("Answer {}", i + 1));
            if let Some(id) = s.answer_flow {
                if let Some(ms) = s.answer_ms {
                    ui.label(RichText::new(format!("{ms} ms")).weak());
                }
                if ui
                    .link(format!("flow #{id}"))
                    .on_hover_text("Show it in History")
                    .clicked()
                {
                    history = Some(id);
                }
                let picked = s
                    .answer
                    .selected()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(str::to_string);
                if ui
                    .add_enabled(
                        picked.is_some() && s.reading_rx.is_none(),
                        egui::Button::new("Use selection as value"),
                    )
                    .on_hover_text(
                        "Read what stands here from every answer, for the later requests",
                    )
                    .on_disabled_hover_text("Select the value in the answer below first")
                    .clicked()
                    && let Some(value) = picked
                    && let Some(st) = s.chain.steps.get(i)
                {
                    s.error = None;
                    s.reading_rx = Some((
                        st.id.clone(),
                        self.backend
                            .stepper(StepperCall::Reading, json!({ "flow": id, "value": value })),
                    ));
                }
            }
        });
        self.stepper_reads(ui);
        ui.separator();
        let s = &mut self.stepper;
        if s.answer_flow.is_some() {
            s.answer.show(ui);
        } else {
            ui.label(
                RichText::new(if s.outcome.is_some() {
                    "This request was not sent in the last run."
                } else {
                    "Run the chain to see the answer here."
                })
                .weak(),
            );
        }
        if let Some(id) = history {
            self.open_in_history(id);
        }
    }

    /// The values read from the selected step's answer.
    fn stepper_reads(&mut self, ui: &mut egui::Ui) {
        let s = &mut self.stepper;
        let i = s.selected;
        let Some(step) = s.chain.steps.get_mut(i) else {
            return;
        };
        let (mut rename, mut remove, mut add) = (None, None, false);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Values read from this answer").small());
            add = ui
                .small_button("+ Add")
                .on_hover_text("Add one by hand; or select a value in the answer")
                .clicked();
        });
        if !step.reads.is_empty() {
            egui::ScrollArea::vertical()
                .id_salt("stepper-reads")
                .max_height(z(150.0))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (k, r) in step.reads.iter_mut().enumerate() {
                        // Rows that wrap: a grid squeezes its fields.
                        ui.horizontal_wrapped(|ui| {
                            // The name is taken when typing ends, so that
                            // the requests using it follow once.
                            let mut text = match &s.naming {
                                Some((a, b, t)) if (*a, *b) == (i, k) => t.clone(),
                                _ => r.var.clone(),
                            };
                            let f = ui
                                .add(
                                    egui::TextEdit::singleline(&mut text)
                                        .desired_width(z(110.0))
                                        .hint_text("name"),
                                )
                                .on_hover_text(format!(
                                    "Use it as {{{{{}}}}} in a later request",
                                    r.var
                                ));
                            if f.changed() {
                                s.naming = Some((i, k, text.clone()));
                            }
                            if f.lost_focus() {
                                rename = Some((k, text));
                            }
                            egui::ComboBox::from_id_salt(("stepper-place", k))
                                .selected_text(r.place.label())
                                .width(z(90.0))
                                .show_ui(ui, |ui| {
                                    for p in Place::ALL {
                                        ui.selectable_value(&mut r.place, p, p.label());
                                    }
                                });
                            ui.add(
                                egui::TextEdit::singleline(&mut r.at)
                                    .desired_width(z(120.0))
                                    .hint_text(r.place.hint()),
                            );
                            if r.place == Place::Header {
                                ui.add(
                                    egui::TextEdit::singleline(&mut r.narrow)
                                        .desired_width(z(100.0))
                                        .hint_text("regex, optional"),
                                )
                                .on_hover_text(
                                    "Only the part of the header its first group matches",
                                );
                            } else if !r.narrow.is_empty() {
                                ui.label(RichText::new(&r.narrow).monospace().small())
                                    .on_hover_text("Narrowed by this regex");
                            }
                            if ui.small_button("✕").on_hover_text("Remove").clicked() {
                                remove = Some(k);
                            }
                            if let Some(v) = s.outcome.as_ref().and_then(|o| o.value(&r.var)) {
                                let shown = RichText::new(cut(v, 40)).monospace().small();
                                ui.add(egui::Label::new(shown.color(GREEN)).extend())
                                    .on_hover_text(v);
                            }
                        });
                    }
                });
        }
        if let Some((k, text)) = rename {
            s.naming = None;
            let text = text.trim();
            if !text.is_empty() && s.chain.steps[i].reads[k].var != text {
                s.chain.rename_read(i, k, text);
            }
        }
        if let Some(k) = remove {
            s.chain.steps[i].reads.remove(k);
            s.naming = None;
        }
        if add {
            let var = s.chain.free_var("value");
            s.chain.steps[i].reads.push(Read::new(var));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definition(name: &str) -> Value {
        json!({ "name": name, "max_sends": 1, "steps": [
            { "id": "step1", "op": "send", "into": "step1", "target": "https://a.test",
              "request": "GET / HTTP/1.1\r\n\r\n" } ] })
    }

    /// `WorkflowList` as the daemon answers it.
    fn list() -> Value {
        let row = |name: &str, definition: Value| json!({ "id": 1, "name": name, "definition": definition, "sha256": "ab", "created_ms": 1, "updated_ms": 2 });
        json!([
            row(
                "a loop",
                json!({ "name": "a loop", "steps": [{ "op": "log", "message": "x" }] })
            ),
            row("login", definition("login")),
        ])
    }

    #[test]
    fn a_typed_name_is_one_a_workflow_may_have() {
        assert_eq!(name_chars("Log in, as_ann 2"), "Log-in--as_ann-2");
    }

    #[test]
    fn chains_are_listed_before_other_workflows() {
        let l = saved(&list());
        assert_eq!(l[0].name, "login");
        assert!(l[0].other.is_none());
        assert!(l[1].other.as_deref().unwrap().contains("log"));
    }

    #[test]
    fn unsaved_changes_are_not_lost_without_asking() {
        let mut s = StepperUi {
            list: saved(&list()),
            ..StepperUi::default()
        };
        s.leave_to(Leave::Open("login".into()));
        assert_eq!(s.opened.as_deref(), Some("login"));
        assert!(!s.dirty());
        s.sync_request();
        s.request.replace(0..3, b"PUT");
        s.sync_request();
        assert!(s.dirty());
        s.leave_to(Leave::New);
        assert_eq!(s.leave, Some(Leave::New));
        assert_eq!(s.chain.steps[0].request, "PUT / HTTP/1.1\r\n\r\n");
        s.go(Leave::New);
        assert!(s.chain.steps.is_empty() && s.opened.is_none());
    }

    #[test]
    fn the_editor_follows_the_selected_step() {
        let mut s = StepperUi::default();
        s.chain.add("https://a.test", "GET /1 HTTP/1.1\r\n\r\n");
        s.chain.add("https://a.test", "GET /2 HTTP/1.1\r\n\r\n");
        s.sync_request();
        s.selected = 1;
        s.sync_request();
        assert!(s.request.bytes().starts_with(b"GET /2"));
        // Moving the shown step keeps its text with it.
        s.chain.steps.swap(0, 1);
        s.selected = 0;
        s.changed_steps();
        s.sync_request();
        s.request.replace(5..6, b"9");
        s.sync_request();
        assert!(s.chain.steps[0].request.starts_with("GET /9"));
        assert!(s.chain.steps[1].request.starts_with("GET /1"));
    }

    #[test]
    fn every_step_can_be_removed() {
        let mut s = StepperUi::default();
        s.chain.add("https://a.test", "GET /1 HTTP/1.1\r\n\r\n");
        s.chain.add("https://a.test", "GET /2 HTTP/1.1\r\n\r\n");
        s.selected = 1;
        s.sync_request();
        s.remove(1);
        assert_eq!(s.selected, 0);
        s.sync_request();
        assert!(s.request.bytes().starts_with(b"GET /1"));
        s.remove(0);
        // What the view still asks for in the frame of the click.
        assert!(s.chain.steps.is_empty());
        assert!(s.chain.problems(s.selected).is_empty());
        assert!(s.chain.values_before(s.selected).is_empty());
        s.sync_request();
        assert!(s.loaded.is_none());
        // A new first step does not show the removed one's text.
        s.selected = s.chain.add("https://b.test", "GET /3 HTTP/1.1\r\n\r\n");
        s.changed_steps();
        s.sync_request();
        assert!(s.request.bytes().starts_with(b"GET /3"));
    }

    /// Where `text` was drawn, in the shapes of a frame.
    fn drawn(shape: &egui::Shape, text: &str) -> Option<egui::Pos2> {
        match shape {
            egui::Shape::Text(t) if t.galley.text() == text => {
                Some(t.visual_bounding_rect().center())
            }
            egui::Shape::Vec(v) => v.iter().find_map(|s| drawn(s, text)),
            _ => None,
        }
    }

    /// One frame of the view; where `text` is in it.
    fn frame(
        ctx: &egui::Context,
        app: &mut App,
        events: Vec<egui::Event>,
        text: &str,
    ) -> Option<egui::Pos2> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1400.0, 800.0),
            )),
            events,
            ..Default::default()
        };
        let mut full = ctx.run_ui(input, |ui| app.stepper_view(ui));
        full.textures_delta.clear();
        full.shapes.iter().find_map(|s| drawn(&s.shape, text))
    }

    #[test]
    fn removing_the_last_step_shows_the_empty_view() {
        let ctx = egui::Context::default();
        let mut app = App::new(&ctx, None, crate::app::View::Stepper).unwrap();
        // Nothing here may touch the settings of whoever runs the test.
        app.config_path = None;
        for n in 1..=2 {
            let request = format!("GET /{n} HTTP/1.1\r\n\r\n");
            app.stepper.chain.add("https://a.test", &request);
        }
        for left in [1, 0] {
            frame(&ctx, &mut app, vec![], "Remove");
            let pos = frame(&ctx, &mut app, vec![], "Remove").expect("the button");
            let press = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            frame(&ctx, &mut app, vec![egui::Event::PointerMoved(pos)], "");
            frame(&ctx, &mut app, vec![press(true)], "");
            frame(&ctx, &mut app, vec![press(false)], "");
            assert_eq!(app.stepper.chain.steps.len(), left);
        }
        assert!(frame(&ctx, &mut app, vec![], "Start with an empty request").is_some());
    }
}
