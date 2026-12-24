//! The Decoder view: bytes through a chain of steps (decode, encode, hash),
//! each step's output in the exact-bytes editor, "Smart decode" guessing
//! the next step. Pure and local (`oxytalon-codec`): nothing goes to the
//! daemon. Bytes come from any editor's "→ Decoder" button and can go back
//! into the editor they came from when that one is editable.

use std::ops::Range;

use egui::{RichText, Vec2};
use oxytalon_codec::{Codec, CodecError, Dir, Op};

use super::{AMBER, App, RED, View};
use crate::editor::ByteEditor;

/// Steps at most (one editor each).
pub const MAX_STEPS: usize = 16;
const SALTS: [&str; MAX_STEPS] = [
    "dec-0", "dec-1", "dec-2", "dec-3", "dec-4", "dec-5", "dec-6", "dec-7", "dec-8", "dec-9",
    "dec-10", "dec-11", "dec-12", "dec-13", "dec-14", "dec-15",
];
const PANE_H: f32 = 150.0;
/// The heights a pane can be dragged to (before pane zoom).
const PANE_MIN: f32 = 48.0;
const PANE_MAX: f32 = 4000.0;

/// A drag handle under a pane: dragging it makes the pane above taller or
/// shorter (`h`, in unzoomed points), a double click puts it back.
fn splitter(ui: &mut egui::Ui, id: impl std::hash::Hash + std::fmt::Debug, h: &mut f32) {
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), crate::panes::z(7.0)),
        egui::Sense::hover(),
    );
    let resp = ui.interact(
        rect,
        ui.scope_id().with(("decoder-split", id)),
        egui::Sense::click_and_drag(),
    );
    let active = resp.hovered() || resp.dragged();
    if active {
        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
    }
    let stroke = if active {
        ui.visuals().widgets.active.fg_stroke
    } else {
        ui.visuals().widgets.noninteractive.bg_stroke
    };
    ui.painter().hline(rect.x_range(), rect.center().y, stroke);
    if resp.dragged() {
        *h = drag_height(*h, resp.drag_delta().y, crate::panes::z(1.0));
    }
    if resp.double_clicked() {
        *h = PANE_H;
    }
    resp.on_hover_text("Drag to resize; double-click resets");
}

/// The new height after dragging `dy` screen points at pane zoom `scale`.
fn drag_height(h: f32, dy: f32, scale: f32) -> f32 {
    (h + dy / scale.max(0.01)).clamp(PANE_MIN, PANE_MAX)
}

/// Where the Decoder's input came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A captured flow in History (read-only).
    Flow(i64),
    /// A held message in Intercept.
    Held(u64),
    /// A replay session's request.
    Replay(i64),
    /// A replay response (read-only).
    ReplayResponse(i64),
}

impl Source {
    fn label(self) -> String {
        match self {
            Source::Flow(id) => format!("flow #{id}"),
            Source::Held(id) => format!("held message #{id}"),
            Source::Replay(id) => format!("replay session {id}"),
            Source::ReplayResponse(id) => format!("replay response (flow #{id})"),
        }
    }

    /// Results can be written back into it.
    fn editable(self) -> bool {
        matches!(self, Source::Held(_) | Source::Replay(_))
    }
}

/// What a step does: a built-in codec op (run locally, synchronously) or an
/// extension transform (run by the daemon through the extension's command).
enum StepKind {
    Op(Op),
    /// `ext` is the extension id, `command` the command it runs, `title`
    /// the Decoder menu label.
    Ext {
        ext: String,
        command: String,
        title: String,
    },
}

/// One byte-to-byte transform a loaded extension offers the Decoder.
#[derive(Clone)]
pub struct ExtTransform {
    pub ext: String,
    pub command: String,
    pub title: String,
}

/// An extension transform step waiting for the daemon to run it.
pub struct Pending {
    pub seq: u64,
    pub ext: String,
    pub command: String,
    pub input: Vec<u8>,
}

struct Step {
    kind: StepKind,
    /// Why Smart decode chose this step.
    guessed: Option<String>,
    /// Notes, or why the step failed.
    result: Result<Vec<String>, String>,
    view: ByteEditor,
    /// An extension step waiting on the daemon.
    busy: bool,
    /// The output pane's height (dragged with the splitter under it).
    height: f32,
    /// The run this step's output belongs to (an extension step); a later
    /// reply with a different seq is stale and ignored.
    seq: u64,
}

pub struct DecoderUi {
    input: ByteEditor,
    /// The input pane's height (dragged with the splitter under it).
    input_height: f32,
    steps: Vec<Step>,
    source: Option<(Source, Range<usize>)>,
    message: Option<String>,
    /// Bytes to write back into the source, for the app to apply.
    write_back: Option<(Source, Range<usize>, Vec<u8>)>,
    /// Monotonic run counter for extension steps.
    next_seq: u64,
    /// Extension steps to fire, drained by the app each frame.
    pending: Vec<Pending>,
}

impl Default for DecoderUi {
    fn default() -> Self {
        let mut input = ByteEditor::new("decoder-input", false);
        input.enter_crlf = false;
        DecoderUi {
            input,
            input_height: PANE_H,
            steps: Vec::new(),
            source: None,
            message: None,
            write_back: None,
            next_seq: 0,
            pending: Vec::new(),
        }
    }
}

fn error_text(e: &CodecError) -> String {
    e.to_string()
}

impl DecoderUi {
    /// New input: the steps stay and run on it.
    pub fn load(&mut self, bytes: Vec<u8>, source: Option<(Source, Range<usize>)>) {
        self.input.set(bytes);
        self.source = source;
        self.message = None;
        self.recompute(0);
    }

    pub fn input(&self) -> &[u8] {
        self.input.bytes()
    }

    /// The last step's output (the input when there are no steps).
    pub fn output(&self) -> &[u8] {
        self.steps
            .last()
            .map_or(self.input.bytes(), |s| s.view.bytes())
    }

    /// The built-in codec ops among the steps (extension steps are left
    /// out).
    pub fn ops(&self) -> Vec<Op> {
        self.steps
            .iter()
            .filter_map(|s| match &s.kind {
                StepKind::Op(op) => Some(*op),
                StepKind::Ext { .. } => None,
            })
            .collect()
    }

    /// The first failing step and why.
    pub fn error(&self) -> Option<(usize, &str)> {
        self.steps
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.result.as_ref().err().map(|e| (i, e.as_str())))
    }

    pub fn push(&mut self, op: Op, guessed: Option<String>) -> bool {
        self.push_kind(StepKind::Op(op), guessed)
    }

    /// Add an extension transform step.
    pub fn push_ext(&mut self, ext: String, command: String, title: String) -> bool {
        self.push_kind(
            StepKind::Ext {
                ext,
                command,
                title,
            },
            None,
        )
    }

    fn push_kind(&mut self, kind: StepKind, guessed: Option<String>) -> bool {
        if self.steps.len() >= MAX_STEPS {
            self.message = Some(format!("at most {MAX_STEPS} steps"));
            return false;
        }
        let i = self.steps.len();
        self.steps.push(Step {
            kind,
            guessed,
            result: Ok(Vec::new()),
            view: ByteEditor::new(SALTS[i], true),
            busy: false,
            height: PANE_H,
            seq: 0,
        });
        self.recompute(i);
        true
    }

    /// Guess and add the next decoding step; false when nothing fits.
    pub fn smart(&mut self) -> bool {
        if self.error().is_some() {
            self.message = Some("fix or remove the failing step first".into());
            return false;
        }
        match oxytalon_codec::guess(self.output()) {
            Some(g) => {
                self.message = None;
                self.push(g.op, Some(g.reason))
            }
            None => match oxytalon_codec::finish(self.output()) {
                // Decoded down to binary: show it as hex, which is also what
                // `<@d_hex>` took in when the value was built.
                Some(g) if !self.steps.is_empty() => {
                    self.message = None;
                    self.push(g.op, Some(g.reason))
                }
                _ => {
                    self.message = Some("Smart decode: nothing recognised".into());
                    false
                }
            },
        }
    }

    /// Smart decode until nothing fits.
    pub fn smart_all(&mut self) -> usize {
        let mut n = 0;
        while self.steps.len() < MAX_STEPS && self.smart() {
            n += 1;
            if self.error().is_some() {
                break;
            }
        }
        if n > 0 {
            self.message = Some(format!("Smart decode: {n} steps"));
        }
        n
    }

    pub fn clear_steps(&mut self) {
        self.steps.clear();
        self.message = None;
    }

    /// Run steps `from..` again on their inputs. Built-in ops run here and
    /// now; an extension step is queued in `pending` (the app fires it
    /// against the daemon) and the steps after it wait for its reply, so
    /// the chain stops at the first extension step and resumes in
    /// [`DecoderUi::on_transform`].
    fn recompute(&mut self, from: usize) {
        let mut fire: Option<Pending> = None;
        for i in from..self.steps.len() {
            let (before, rest) = self.steps.split_at_mut(i);
            let step = &mut rest[0];
            let failed_before = before.last().is_some_and(|p| p.result.is_err() || p.busy);
            if failed_before {
                step.busy = false;
                step.result = Err("an earlier step failed".into());
                step.view.set(Vec::new());
                continue;
            }
            let src = before.last().map_or(self.input.bytes(), |p| p.view.bytes());
            match &step.kind {
                StepKind::Op(op) => match oxytalon_codec::run(*op, src) {
                    Ok(o) => {
                        step.busy = false;
                        step.result = Ok(o.notes);
                        step.view.set(o.bytes);
                    }
                    Err(e) => {
                        step.busy = false;
                        step.result = Err(error_text(&e));
                        step.view.set(Vec::new());
                    }
                },
                StepKind::Ext { ext, command, .. } => {
                    self.next_seq += 1;
                    let seq = self.next_seq;
                    step.seq = seq;
                    step.busy = true;
                    step.result = Ok(vec!["running…".into()]);
                    fire = Some(Pending {
                        seq,
                        ext: ext.clone(),
                        command: command.clone(),
                        input: src.to_vec(),
                    });
                    // The steps after it wait for the reply.
                    break;
                }
            }
        }
        if let Some(p) = fire {
            self.pending.push(p);
        }
    }

    /// Drain the extension steps the app should run against the daemon.
    pub fn take_pending(&mut self) -> Vec<Pending> {
        std::mem::take(&mut self.pending)
    }

    /// Apply an extension transform's result (or error) to the step with
    /// this run `seq`, then recompute the steps after it. A stale reply
    /// (the step changed since) is ignored.
    pub fn on_transform(&mut self, seq: u64, result: Result<Vec<u8>, String>) {
        let Some(i) = self.steps.iter().position(|s| s.busy && s.seq == seq) else {
            return;
        };
        let step = &mut self.steps[i];
        step.busy = false;
        match result {
            Ok(bytes) => {
                step.result = Ok(Vec::new());
                step.view.set(bytes);
            }
            Err(e) => {
                step.result = Err(e);
                step.view.set(Vec::new());
            }
        }
        self.recompute(i + 1);
    }

    fn remove(&mut self, i: usize) {
        self.steps.remove(i);
        // Editors keep their salts by position.
        for (k, s) in self.steps.iter_mut().enumerate().skip(i) {
            let bytes = s.view.bytes().to_vec();
            s.view = ByteEditor::new(SALTS[k], true);
            s.view.set(bytes);
        }
        self.recompute(i);
    }

    /// Bytes to write back into their source, once.
    pub fn take_write_back(&mut self) -> Option<(Source, Range<usize>, Vec<u8>)> {
        self.write_back.take()
    }

    /// The source's selection now covers `len` bytes (after a write-back).
    pub fn source_written(&mut self, len: usize) {
        if let Some((_, r)) = &mut self.source {
            *r = r.start..r.start + len;
        }
    }
}

fn op_menu(ui: &mut egui::Ui, dir: Dir, hashes: bool) -> Option<Op> {
    let mut picked = None;
    for c in Codec::for_dir(dir) {
        let is_hash = matches!(
            c,
            Codec::Sha224 | Codec::Sha256 | Codec::Sha384 | Codec::Sha512
        );
        if is_hash != hashes {
            continue;
        }
        if ui.button(c.name()).on_hover_text(c.describe()).clicked() {
            picked = Some(Op { dir, codec: c });
            ui.close();
        }
    }
    picked
}

impl App {
    /// Load bytes from an editor into the Decoder and show it.
    pub(super) fn send_to_decoder(&mut self, bytes: Vec<u8>, from: Source, range: Range<usize>) {
        self.decoder.load(bytes, Some((from, range)));
        self.view = View::Decoder;
    }

    /// Collect "→ Decoder" presses from the editors that offer it.
    pub(super) fn decoder_pickup(&mut self) {
        let picks = [
            (
                self.flow_view.req.view.take_to_decoder(),
                self.selected_flow.map(Source::Flow),
            ),
            (
                self.flow_view.resp.view.take_to_decoder(),
                self.selected_flow.map(Source::Flow),
            ),
            (
                self.fuzzer.flow_view.req.view.take_to_decoder(),
                self.fuzzer.flow.as_ref().map(|f| Source::Flow(f.id)),
            ),
            (
                self.fuzzer.flow_view.resp.view.take_to_decoder(),
                self.fuzzer.flow.as_ref().map(|f| Source::Flow(f.id)),
            ),
            (
                self.held_editor.take_to_decoder(),
                self.held_selected.map(Source::Held),
            ),
            (
                self.replay_editor.take_to_decoder(),
                self.replay_selected.map(Source::Replay),
            ),
            (
                self.replay_sends.view.take_to_decoder(),
                self.replay_sends.flow().map(Source::Flow),
            ),
            (
                self.response_view.take_to_decoder(),
                self.response_shown.map(Source::ReplayResponse),
            ),
        ];
        for (pick, src) in picks {
            if let (Some((bytes, range)), Some(src)) = (pick, src) {
                self.send_to_decoder(bytes, src, range);
            }
        }
        if let Some((src, range, bytes)) = self.decoder.take_write_back() {
            if matches!(src, Source::Replay(_)) {
                self.replay_to_draft();
            }
            let (editor, current, view) = match src {
                Source::Held(id) => (
                    &mut self.held_editor,
                    self.held_selected == Some(id),
                    View::Proxy,
                ),
                Source::Replay(id) => (
                    &mut self.replay_editor,
                    self.replay_selected == Some(id),
                    View::Replay,
                ),
                _ => return,
            };
            if !current {
                self.log.info(format!(
                    "{} is no longer shown; copy the result instead",
                    src.label()
                ));
            } else if editor.replace(range, &bytes) {
                self.decoder.source_written(bytes.len());
                self.log.info(format!(
                    "replaced {} bytes in {} with the Decoder's result",
                    bytes.len(),
                    src.label()
                ));
                self.view = view;
            } else {
                self.log
                    .info("the source changed since; copy the result instead");
            }
        }
    }

    pub(super) fn decoder_view(&mut self, ui: &mut egui::Ui) {
        // The transforms loaded extensions offer; read before borrowing the
        // decoder. Fetch the extension list once if the Project view hasn't.
        if self.extensions.list().is_none() && self.conn == crate::client::ConnState::Connected {
            self.extensions.mark_listing();
            self.backend.list_extensions();
        }
        let transforms = self.extensions.transforms();
        let d = &mut self.decoder;
        ui.horizontal_wrapped(|ui| {
            let mut add = None;
            let mut add_ext: Option<ExtTransform> = None;
            ui.menu_button("Decode ▾", |ui| add = op_menu(ui, Dir::Decode, false));
            ui.menu_button("Encode ▾", |ui| add = op_menu(ui, Dir::Encode, false));
            ui.menu_button("Hash ▾", |ui| add = op_menu(ui, Dir::Encode, true));
            if !transforms.is_empty() {
                ui.menu_button("Transform ▾", |ui| {
                    for t in &transforms {
                        if ui
                            .button(&t.title)
                            .on_hover_text(format!("extension {}", t.ext))
                            .clicked()
                        {
                            add_ext = Some(t.clone());
                            ui.close();
                        }
                    }
                });
            }
            if let Some(op) = add {
                d.message = None;
                d.push(op, None);
            }
            if let Some(t) = add_ext {
                d.message = None;
                d.push_ext(t.ext, t.command, t.title);
            }
            ui.separator();
            if ui
                .button("Smart decode")
                .on_hover_text("Guess the next decoding step from the last output")
                .clicked()
            {
                d.smart();
            }
            if ui
                .button("Smart decode all")
                .on_hover_text("Guess and add steps until nothing is recognised")
                .clicked()
            {
                d.smart_all();
            }
            if ui
                .add_enabled(!d.steps.is_empty(), egui::Button::new("Clear steps"))
                .clicked()
            {
                d.clear_steps();
            }
            if let Some(m) = &d.message {
                ui.label(RichText::new(m).color(AMBER));
            }
        });
        ui.horizontal(|ui| {
            ui.strong("Input");
            match &d.source {
                Some((src, r)) => ui.label(
                    RichText::new(format!(
                        "from {}, bytes {}..{}{}",
                        src.label(),
                        r.start,
                        r.end,
                        if src.editable() {
                            " (results can be written back)"
                        } else {
                            ""
                        }
                    ))
                    .weak(),
                ),
                None => ui.label(
                    RichText::new(
                        "type or paste, or use → Decoder in History, Intercept or Replay",
                    )
                    .weak(),
                ),
            };
        });
        let w = ui.available_width();
        let mut changed = false;
        egui::ScrollArea::vertical()
            .id_salt("decoder-steps")
            .auto_shrink(false)
            .show(ui, |ui| {
                let h = crate::panes::z(d.input_height);
                ui.allocate_ui(Vec2::new(w - 16.0, h), |ui| {
                    ui.set_height(h);
                    changed = d.input.show(ui);
                });
                splitter(ui, "input", &mut d.input_height);
                if let Some((bytes, _)) = d.input.take_to_decoder() {
                    d.input.set(bytes);
                    changed = true;
                }
                let mut remove = None;
                let mut use_as_input = None;
                let mut set_op = None;
                let mut write_back = None;
                let editable_source = d.source.clone().filter(|(s, _)| s.editable());
                for (i, step) in d.steps.iter_mut().enumerate() {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!("{}.", i + 1));
                        match &step.kind {
                            StepKind::Op(op) => {
                                let cur = *op;
                                egui::ComboBox::from_id_salt(("decoder-op", i))
                                    .selected_text(cur.label())
                                    .show_ui(ui, |ui| {
                                        for dir in [Dir::Decode, Dir::Encode] {
                                            for c in Codec::for_dir(dir) {
                                                let op = Op { dir, codec: c };
                                                if ui
                                                    .selectable_label(cur == op, op.label())
                                                    .on_hover_text(c.describe())
                                                    .clicked()
                                                {
                                                    set_op = Some((i, op));
                                                }
                                            }
                                        }
                                    });
                            }
                            StepKind::Ext { title, ext, .. } => {
                                ui.label(RichText::new(title).strong())
                                    .on_hover_text(format!("extension {ext}"));
                            }
                        }
                        if step.busy {
                            ui.spinner();
                        }
                        if let Some(g) = &step.guessed {
                            ui.label(RichText::new(format!("guessed: {g}")).weak());
                        }
                        match &step.result {
                            Ok(notes) => {
                                ui.label(
                                    RichText::new(format!("{} bytes", step.view.bytes().len()))
                                        .weak(),
                                );
                                for n in notes {
                                    ui.label(RichText::new(n).color(AMBER));
                                }
                            }
                            Err(e) => {
                                ui.label(RichText::new(e).color(RED));
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("✕").on_hover_text("Remove this step").clicked() {
                                remove = Some(i);
                            }
                            let ok = step.result.is_ok();
                            if ui
                                .add_enabled(ok, egui::Button::new("Use as input"))
                                .on_hover_text("Make this output the input and drop the steps")
                                .clicked()
                            {
                                use_as_input = Some(step.view.bytes().to_vec());
                            }
                            if let Some((src, range)) = &editable_source
                                && ui
                                    .add_enabled(
                                        ok,
                                        egui::Button::new(format!("Write back to {}", src.label())),
                                    )
                                    .on_hover_text(
                                        "Replace the bytes this input came from with this output",
                                    )
                                    .clicked()
                            {
                                write_back =
                                    Some((*src, range.clone(), step.view.bytes().to_vec()));
                            }
                        });
                    });
                    if step.result.is_ok() {
                        let h = crate::panes::z(step.height);
                        ui.allocate_ui(Vec2::new(w - 16.0, h), |ui| {
                            ui.set_height(h);
                            step.view.show(ui);
                        });
                        splitter(ui, i, &mut step.height);
                        if let Some((bytes, _)) = step.view.take_to_decoder() {
                            use_as_input = Some(bytes);
                        }
                    } else {
                        ui.separator();
                    }
                }
                if let Some((i, op)) = set_op {
                    d.steps[i].kind = StepKind::Op(op);
                    d.steps[i].guessed = None;
                    d.recompute(i);
                }
                if let Some(i) = remove {
                    d.remove(i);
                }
                if let Some(b) = use_as_input {
                    d.input.set(b);
                    d.steps.clear();
                    d.source = None;
                    changed = true;
                }
                d.write_back = write_back;
                if d.steps.is_empty() {
                    ui.add_space(crate::panes::z(8.0));
                    ui.label(
                        RichText::new(
                            "Add a step (Decode, Encode, Hash) or press Smart decode. Each step's \
                             output is shown exactly, with its hex.",
                        )
                        .weak(),
                    );
                }
            });
        if changed {
            d.recompute(0);
        }
        // Fire any extension transform steps whose input is ready. Bytes go
        // to the command as base64 under "input".
        for p in self.decoder.take_pending() {
            let input_b64 = oxytalon_codec::run(Op::encode(Codec::Base64), &p.input)
                .map(|o| String::from_utf8_lossy(&o.bytes).into_owned())
                .unwrap_or_default();
            let params = serde_json::json!({ "input": input_b64 }).to_string();
            self.backend
                .run_decoder_transform(p.seq, p.ext, p.command, params);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dragging_a_splitter_follows_the_zoom_and_stays_in_bounds() {
        assert_eq!(drag_height(150.0, 50.0, 1.0), 200.0);
        // At 200% a 50-point drag is 25 points of unzoomed height.
        assert_eq!(drag_height(150.0, 50.0, 2.0), 175.0);
        assert_eq!(drag_height(150.0, -1000.0, 1.0), PANE_MIN);
        assert_eq!(drag_height(150.0, 1e6, 1.0), PANE_MAX);
    }

    #[test]
    fn chain_recomputes_and_reports_the_failing_step() {
        let mut d = DecoderUi::default();
        d.load(b"cSUzRCUzQ3NjcmlwdCUzRQ==".to_vec(), None);
        assert_eq!(d.smart_all(), 2);
        assert_eq!(d.output(), b"q=<script>");
        assert_eq!(d.ops(), [Op::decode(Codec::Base64), Op::decode(Codec::Url)]);
        // New input runs through the same steps.
        d.load(b"YSUyMGI=".to_vec(), Some((Source::Replay(3), 5..13)));
        assert_eq!(d.output(), b"a b");
        // A failing step is named; the steps after it do not run.
        d.load(b"not base64!".to_vec(), None);
        assert_eq!(d.error().map(|e| e.0), Some(0));
        assert!(d.output().is_empty());
        d.remove(0);
        assert_eq!(d.output(), b"not base64!");
        // Binary output stays exact.
        d.clear_steps();
        d.load(b"AAEC/w==".to_vec(), None);
        d.push(Op::decode(Codec::Base64), None);
        assert_eq!(d.output(), [0, 1, 2, 255]);
        d.push(Op::encode(Codec::Hex), None);
        assert_eq!(d.output(), b"000102ff");
        // Hex of binary bytes is not guessed as anything more readable.
        assert!(!d.smart());
    }

    #[test]
    fn smart_decode_reverses_nested_transform_tags_to_hex() {
        // <@urlencode><@base64><@d_hex>DEADBEEF</@d_hex></@base64></@urlencode>
        let mut d = DecoderUi::default();
        d.load(b"3q2%2B7w%3D%3D".to_vec(), None);
        assert_eq!(d.smart_all(), 3);
        assert_eq!(
            d.ops(),
            [
                Op::decode(Codec::Url),
                Op::decode(Codec::Base64),
                Op::encode(Codec::Hex)
            ]
        );
        assert_eq!(d.output(), b"deadbeef");
        // Nothing more after the hex step.
        assert!(!d.smart());
    }

    #[test]
    fn an_extension_step_queues_runs_async_and_feeds_the_chain() {
        let mut d = DecoderUi::default();
        d.load(b"hello".to_vec(), None);
        // Adding an extension step queues a run with the step's input; its
        // output is not known yet (the daemon hasn't answered).
        assert!(d.push_ext("x".into(), "up".into(), "Upper".into()));
        let p = d.take_pending();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].input, b"hello");
        assert!(d.take_pending().is_empty());
        let seq = p[0].seq;

        // A downstream op added while the step is still busy does not run.
        assert!(d.push(Op::encode(Codec::Hex), None));
        assert!(d.error().is_some());

        // The reply fills the step and the chain resumes through the op.
        d.on_transform(seq, Ok(b"HELLO".to_vec()));
        assert_eq!(d.output(), b"48454c4c4f");
        assert!(d.error().is_none());

        // A stale reply (old seq) is ignored.
        d.on_transform(seq, Ok(b"nope".to_vec()));
        assert_eq!(d.output(), b"48454c4c4f");

        // An error from the command is shown on its step; downstream waits.
        d.load(b"again".to_vec(), None);
        let p = d.take_pending();
        assert_eq!(p.len(), 1);
        d.on_transform(p[0].seq, Err("boom".into()));
        assert_eq!(
            d.error().map(|e| (e.0, e.1.to_string())),
            Some((0, "boom".into()))
        );
    }
}
