//! The Workflows view's graph editor: every step a node on a canvas, the
//! jumps between them as wires, an inspector for the selected step, and
//! the debugger (run live, pause, step, breakpoints) drawn over the graph.
//!
//! The definition stays the JSON text the daemon checks: the canvas parses
//! it, edits the parsed value with the window-free helpers in
//! [`crate::workflow_graph`] and writes it back as text. Node positions are
//! the steps' `pos` keys, which the interpreter ignores.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use egui::{Color32, Pos2, Rect, RichText, Sense, Shape, Stroke, StrokeKind, Vec2, pos2, vec2};
use serde_json::{Value, json};

use super::workflows::{OPS, pretty_definition, run_spec};
use super::{AMBER, App, GREEN, RED};
use crate::client::DebugCall;
use crate::panes::z;
use crate::workflow_data as g2;
use crate::workflow_graph as g;
use g::{FieldKind, NodeState, Port};

/// How often a live session is read while it runs.
const POLL: Duration = Duration::from_millis(300);

/// A debug session the canvas follows.
#[derive(Default)]
pub struct Session {
    pub id: u64,
    /// The last state read (the daemon's view, minus the trace).
    pub view: Value,
    /// Every trace entry so far.
    pub trace: Vec<Value>,
    pub polling: bool,
    pub last_poll: Option<Instant>,
}

impl Session {
    pub fn status(&self) -> &str {
        self.view["status"].as_str().unwrap_or("starting")
    }

    pub fn finished(&self) -> bool {
        self.status() == "finished"
    }

    /// The step it waits at, when paused.
    pub fn at(&self) -> Option<usize> {
        (self.status() == "paused")
            .then(|| self.view["at"]["step"].as_u64().map(|i| i as usize))
            .flatten()
    }

    /// Take a state reply in: the trace comes in pieces (`since`).
    pub fn take(&mut self, mut v: Value) {
        let from = v["trace_from"].as_u64().unwrap_or(0) as usize;
        let more = v["trace"].as_array().cloned().unwrap_or_default();
        self.trace.truncate(from);
        self.trace.extend(more);
        if let Some(o) = v.as_object_mut() {
            o.remove("trace");
        }
        if let Some(id) = v["id"].as_u64() {
            self.id = id;
        }
        self.view = v;
        self.polling = false;
    }
}

/// The graph editor's state.
pub struct GraphUi {
    /// Show the JSON text instead of the graph.
    pub json: bool,
    /// The text the parsed definition came from, and it.
    src: String,
    doc: Option<Value>,
    parse_error: Option<String>,
    pan: Vec2,
    zoom: f32,
    /// The canvas has been fitted to the graph once.
    fitted: bool,
    pub selected: Option<usize>,
    /// An output port being wired.
    wire: Option<(usize, Port)>,
    /// A data output port being wired (step index, port name).
    data_wire: Option<(usize, String)>,
    /// The typed data-port catalogue from the daemon, and whether it has
    /// been asked for yet this session.
    pub ports: crate::workflow_data::Catalogue,
    ports_requested: bool,
    /// Steps to pause at (indices).
    pub breakpoints: BTreeSet<usize>,
    /// The inspector's text fields while they are edited.
    buf: BTreeMap<String, String>,
    buf_for: Option<usize>,
    field_error: Option<String>,
    rename: String,
    /// The policy's hosts while they are edited, and the definition they
    /// were read from.
    hosts_buf: String,
    hosts_for: Option<String>,
    /// Import and export.
    pub path: String,
    pub file_note: Option<Result<String, String>>,
    pub session: Option<Session>,
}

impl Default for GraphUi {
    fn default() -> Self {
        GraphUi {
            json: false,
            src: String::new(),
            doc: None,
            parse_error: None,
            pan: vec2(24.0, 24.0),
            zoom: 1.0,
            fitted: false,
            selected: None,
            wire: None,
            data_wire: None,
            ports: crate::workflow_data::Catalogue::default(),
            ports_requested: false,
            breakpoints: BTreeSet::new(),
            buf: BTreeMap::new(),
            buf_for: None,
            field_error: None,
            rename: String::new(),
            hosts_buf: String::new(),
            hosts_for: None,
            path: default_path(),
            file_note: None,
            session: None,
        }
    }
}

impl GraphUi {
    /// Another definition was loaded: what belonged to the last one goes.
    pub fn forget_run(&mut self) {
        self.fitted = false;
        self.session = None;
        self.selected = None;
        self.breakpoints.clear();
    }
}

/// `workflow.json` in the home directory.
pub fn default_path() -> String {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|h| {
            std::path::PathBuf::from(h)
                .join("workflow.json")
                .display()
                .to_string()
        })
        .unwrap_or_else(|| "workflow.json".into())
}

/// The breakpoints as the daemon names steps.
pub fn breakpoint_labels(def: &Value, set: &BTreeSet<usize>) -> Vec<String> {
    let steps = g::steps(def);
    set.iter()
        .filter_map(|i| steps.get(*i).map(|s| g::label(s, *i)))
        .collect()
}

/// A debug start request: the run spec, breakpoints, and whether to pause
/// before the first step.
pub fn debug_start(spec: Value, breakpoints: Vec<String>, pause: bool) -> Value {
    json!({"run": spec, "breakpoints": breakpoints, "pause": pause})
}

/// A file's text as a workflow definition (an exported one, or a starter
/// copied with its `definition` key).
pub fn import_text(text: &str) -> Result<String, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let def = if v["steps"].is_array() {
        v
    } else if v["definition"]["steps"].is_array() {
        v["definition"].clone()
    } else {
        return Err("not a workflow: it has no steps".into());
    };
    Ok(pretty_definition(&def))
}

/// The colour of an op's node header.
fn op_color(op: &str) -> Color32 {
    match op {
        "branch" | "each" => Color32::from_rgb(0x8a, 0x5c, 0xd6),
        "send" | "command" | "shell" | "pipe" | "console" | "job" => {
            Color32::from_rgb(0xd0, 0x6a, 0x2a)
        }
        "findings" | "endpoints" => Color32::from_rgb(0x2a, 0x9a, 0xa8),
        "finding" => Color32::from_rgb(0xc0, 0x3a, 0x4a),
        "stop" => Color32::from_rgb(0x70, 0x70, 0x78),
        "extract" | "codec" | "replace" | "set" | "javascript" => {
            Color32::from_rgb(0x2f, 0x7f, 0xc8)
        }
        "color" => Color32::from_rgb(0xc8, 0x9a, 0x1e),
        _ => Color32::from_rgb(0x3a, 0x9a, 0x7a),
    }
}

fn port_color(p: Port) -> Color32 {
    match p {
        Port::Then => GREEN,
        Port::Else => RED,
        Port::Body => Color32::from_rgb(0x8a, 0x5c, 0xd6),
        Port::Done | Port::Next => Color32::GRAY,
    }
}

/// A curve from an output port (a node's bottom) to an input port (a
/// node's top), as points. A wire going back up loops round to the right.
/// Data connections are drawn in one colour (teal), apart from the
/// control-flow wires, which are coloured by port.
const DATA_WIRE: Color32 = Color32::from_rgb(0x2a, 0xa8, 0xa0);

/// A left-to-right cubic between a right-edge output port and a left-edge
/// input port (data wires run sideways, control-flow wires top-to-bottom).
fn wire_points_h(a: Pos2, b: Pos2) -> Vec<Pos2> {
    let dx = ((b.x - a.x).abs() * 0.5).max(40.0);
    let c = egui::epaint::CubicBezierShape::from_points_stroke(
        [a, pos2(a.x + dx, a.y), pos2(b.x - dx, b.y), b],
        false,
        Color32::TRANSPARENT,
        Stroke::NONE,
    );
    c.flatten(Some(0.5))
}

fn wire_points(a: Pos2, b: Pos2, side: f32) -> Vec<Pos2> {
    let dy = ((b.y - a.y).abs() * 0.5).max(40.0);
    let back = if b.y < a.y + 20.0 { side } else { 0.0 };
    let c = egui::epaint::CubicBezierShape::from_points_stroke(
        [a, pos2(a.x + back, a.y + dy), pos2(b.x + back, b.y - dy), b],
        false,
        Color32::TRANSPARENT,
        Stroke::NONE,
    );
    c.flatten(Some(0.5))
}

fn draw_wire(p: &egui::Painter, pts: &[Pos2], stroke: Stroke, dashed: bool) {
    if dashed {
        p.extend(Shape::dashed_line(pts, stroke, 6.0, 4.0));
    } else {
        p.add(Shape::line(pts.to_vec(), stroke));
    }
    // An arrow head at the end.
    if let [.., a, b] = pts {
        let d = (*b - *a).normalized() * 7.0;
        let n = vec2(-d.y, d.x) * 0.6;
        p.add(Shape::convex_polygon(
            vec![*b, *b - d + n, *b - d - n],
            stroke.color,
            Stroke::NONE,
        ));
    }
}

impl App {
    /// The parsed definition, parsed again when the text changed.
    fn graph_sync(&mut self) {
        let w = &mut self.workflows;
        if w.graph.src == w.text && (w.graph.doc.is_some() || w.graph.parse_error.is_some()) {
            return;
        }
        w.graph.src = w.text.clone();
        match serde_json::from_str::<Value>(&w.text) {
            Ok(v) if v.is_object() => {
                let n = g::steps(&v).len();
                w.graph.doc = Some(v);
                w.graph.parse_error = None;
                if w.graph.selected.is_some_and(|s| s >= n) {
                    w.graph.selected = None;
                }
                w.graph.breakpoints.retain(|b| *b < n);
                w.graph.buf_for = None;
            }
            Ok(_) => {
                w.graph.doc = None;
                w.graph.parse_error = Some("a workflow is a JSON object".into());
            }
            Err(e) => {
                w.graph.doc = None;
                w.graph.parse_error = Some(format!("not JSON: {e}"));
            }
        }
    }

    /// Write the edited definition back as the editor's text.
    fn graph_commit(&mut self, doc: Value) {
        let w = &mut self.workflows;
        w.text = pretty_definition(&doc);
        w.graph.src = w.text.clone();
        w.graph.doc = Some(doc);
        w.dirty = true;
        w.check = None;
    }

    /// The trace drawn over the graph: the live session's, else the last
    /// report's.
    fn graph_trace(&self) -> Vec<Value> {
        let w = &self.workflows;
        if let Some(s) = &w.graph.session {
            return s.trace.clone();
        }
        w.report
            .as_ref()
            .and_then(|r| r["report"]["trace"].as_array().cloned())
            .unwrap_or_default()
    }

    /// Poll a live session; called every frame the view is shown.
    pub(super) fn graph_tick(&mut self, ctx: &egui::Context) {
        let Some(s) = &mut self.workflows.graph.session else {
            return;
        };
        if s.finished() || s.id == 0 {
            return;
        }
        ctx.request_repaint_after(POLL);
        if s.polling || s.last_poll.is_some_and(|t| t.elapsed() < POLL) {
            return;
        }
        s.polling = true;
        s.last_poll = Some(Instant::now());
        let req = json!({"id": s.id, "since": s.trace.len()});
        self.backend.workflow_debug(DebugCall::State, req);
    }

    /// A debug reply.
    pub(super) fn graph_debug_reply(&mut self, v: Value) {
        let w = &mut self.workflows;
        let s = w.graph.session.get_or_insert_with(Session::default);
        s.take(v);
        if s.finished() {
            w.running = false;
            if s.view["result"].is_object() {
                let mut r = s.view["result"].clone();
                r["report"]["trace"] = Value::Array(s.trace.clone());
                w.report = Some(r);
            }
            if let Some(e) = s.view["error"].as_str() {
                w.error = Some(e.to_string());
            }
        }
    }

    pub(super) fn graph_debug_error(&mut self, msg: String) {
        let w = &mut self.workflows;
        if let Some(s) = &mut w.graph.session {
            s.polling = false;
            if s.id == 0 {
                w.graph.session = None;
            }
        }
        w.running = false;
        w.error = Some(msg);
    }

    fn graph_start(&mut self, pause: bool) {
        let w = &mut self.workflows;
        let spec = match run_spec(
            None,
            Some(&w.text),
            &w.run_flow,
            &w.run_url,
            &w.run_vars,
            &w.run_payload,
        ) {
            Ok(s) => s,
            Err(e) => {
                w.error = Some(e);
                return;
            }
        };
        let labels = w
            .graph
            .doc
            .as_ref()
            .map(|d| breakpoint_labels(d, &w.graph.breakpoints))
            .unwrap_or_default();
        w.error = None;
        w.report = None;
        w.running = true;
        w.graph.session = Some(Session {
            polling: true,
            ..Session::default()
        });
        self.backend
            .workflow_debug(DebugCall::Start, debug_start(spec, labels, pause));
    }

    fn graph_control(&mut self, op: &str) {
        let w = &mut self.workflows;
        let Some(s) = &mut w.graph.session else {
            return;
        };
        if s.id == 0 {
            return;
        }
        let mut req = json!({"id": s.id, "op": op, "since": s.trace.len()});
        if op == "breakpoints" {
            let labels = w
                .graph
                .doc
                .as_ref()
                .map(|d| breakpoint_labels(d, &w.graph.breakpoints))
                .unwrap_or_default();
            req["breakpoints"] = json!(labels);
        }
        s.polling = true;
        self.backend.workflow_debug(DebugCall::Control, req);
    }

    fn graph_toggle_breakpoint(&mut self, i: usize) {
        let b = &mut self.workflows.graph.breakpoints;
        if !b.remove(&i) {
            b.insert(i);
        }
        if self
            .workflows
            .graph
            .session
            .as_ref()
            .is_some_and(|s| !s.finished() && s.id != 0)
        {
            self.graph_control("breakpoints");
        }
    }

    /// The toolbar over the canvas: mode, palette, layout, debugger,
    /// import and export.
    pub(super) fn graph_toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let g = &mut self.workflows.graph;
            ui.selectable_value(&mut g.json, false, "Graph")
                .on_hover_text("Nodes and wires");
            ui.selectable_value(&mut g.json, true, "JSON")
                .on_hover_text("The definition as text");
            ui.separator();
            let live = g.session.as_ref().is_some_and(|s| !s.finished());
            let paused = g.session.as_ref().is_some_and(|s| s.at().is_some());
            let mut act: Option<&str> = None;
            if ui
                .add_enabled(!live, egui::Button::new("▶ Run live"))
                .on_hover_text(
                    "Run the editor's text on the Run pane's input, showing each step as it \
                     runs; pauses at breakpoints",
                )
                .clicked()
            {
                act = Some("live");
            }
            if ui
                .add_enabled(!live, egui::Button::new("Debug"))
                .on_hover_text("Run paused before the first step, then step through it")
                .clicked()
            {
                act = Some("debug");
            }
            if ui
                .add_enabled(paused, egui::Button::new("Step"))
                .on_hover_text("Run one step and pause again")
                .clicked()
            {
                act = Some("step");
            }
            if ui
                .add_enabled(paused, egui::Button::new("Continue"))
                .on_hover_text("Run to the next breakpoint or the end")
                .clicked()
            {
                act = Some("continue");
            }
            if ui
                .add_enabled(live && !paused, egui::Button::new("Pause"))
                .on_hover_text("Pause before the next step")
                .clicked()
            {
                act = Some("pause");
            }
            if ui
                .add_enabled(live, egui::Button::new(RichText::new("Stop").color(RED)))
                .on_hover_text("End the run before the next step")
                .clicked()
            {
                act = Some("stop");
            }
            if let Some(s) = &g.session {
                let (c, t) = match s.status() {
                    "paused" => (
                        AMBER,
                        format!(
                            "paused at {}",
                            s.view["at"]["label"].as_str().unwrap_or("?")
                        ),
                    ),
                    "running" => (GREEN, "running".to_string()),
                    "finished" => (
                        GREEN,
                        format!(
                            "finished: {}",
                            s.view["result"]["report"]["status"]["state"]
                                .as_str()
                                .unwrap_or("ended")
                        ),
                    ),
                    other => (Color32::GRAY, other.to_string()),
                };
                ui.colored_label(c, t);
                if s.finished() && ui.small_button("Clear").clicked() {
                    act = Some("clear");
                }
            }
            match act {
                Some("live") => self.graph_start(false),
                Some("debug") => self.graph_start(true),
                Some("clear") => self.workflows.graph.session = None,
                Some(op) => self.graph_control(op),
                None => {}
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.weak("Add:");
            // The row's right edge before any chip: a chip wider than the
            // room left widens the Ui, so later checks must not use it.
            let right = ui.max_rect().right();
            for op in OPS {
                // A framed chip does not wrap by itself in a wrapped row (it
                // would squeeze into what is left of the line, a letter
                // wide), so start a new row when it does not fit.
                let text_w = ui
                    .painter()
                    .layout_no_wrap(
                        op.to_string(),
                        egui::TextStyle::Body.resolve(ui.style()),
                        egui::Color32::WHITE,
                    )
                    .size()
                    .x;
                let chip = text_w + 12.0 + ui.spacing().item_spacing.x;
                if ui.cursor().min.x + chip > right {
                    ui.end_row();
                }
                let id = egui::Id::unique(("wf-palette", op));
                let r = ui
                    .dnd_drag_source(id, op.to_string(), |ui| {
                        egui::Frame::new()
                            .fill(op_color(op).gamma_multiply(0.35))
                            .corner_radius(4.0)
                            .inner_margin(egui::Margin::symmetric(6, 2))
                            .show(ui, |ui| {
                                ui.add(egui::Label::new(op).wrap_mode(egui::TextWrapMode::Extend))
                            });
                    })
                    .response;
                if r.on_hover_text("Drag onto the canvas, or click to add")
                    .clicked()
                {
                    self.graph_add(op, None);
                }
            }
            ui.separator();
            let g = &mut self.workflows.graph;
            if ui.small_button("−").on_hover_text("Zoom out").clicked() {
                g.zoom = (g.zoom / 1.2).max(0.3);
            }
            ui.weak(format!("{:.0}%", g.zoom * 100.0));
            if ui.small_button("+").on_hover_text("Zoom in").clicked() {
                g.zoom = (g.zoom * 1.2).min(2.5);
            }
            if ui
                .small_button("Fit")
                .on_hover_text("Show the whole graph")
                .clicked()
            {
                g.fitted = false;
            }
            let has_doc = g.doc.is_some();
            if ui
                .add_enabled(has_doc, egui::Button::new("Auto layout").small())
                .on_hover_text("Place every node again, in rows by where the run goes")
                .clicked()
                && let Some(mut d) = g.doc.clone()
            {
                g::auto_layout(&mut d);
                g.fitted = false;
                self.graph_commit(d);
            }
        });
        ui.horizontal_wrapped(|ui| {
            let g = &mut self.workflows.graph;
            ui.weak("File:");
            ui.add(
                egui::TextEdit::singleline(&mut g.path)
                    .desired_width(z(260.0).min(ui.available_width() - z(40.0)).max(z(80.0)))
                    .hint_text("path to a .json file"),
            );
            let mut note = None;
            if ui
                .small_button("Import")
                .on_hover_text("Load a workflow from the file into the editor (not saved yet)")
                .clicked()
            {
                match std::fs::read_to_string(g.path.trim())
                    .map_err(|e| format!("cannot read {}: {e}", g.path.trim()))
                    .and_then(|t| import_text(&t))
                {
                    Ok(t) => {
                        self.workflows.text = t;
                        self.workflows.dirty = true;
                        self.workflows.selected = None;
                        self.workflows.check = None;
                        self.workflows.report = None;
                        self.workflows.graph.forget_run();
                        note = Some(Ok("imported".to_string()));
                    }
                    Err(e) => note = Some(Err(e)),
                }
            }
            let g = &mut self.workflows.graph;
            if ui
                .small_button("Export")
                .on_hover_text("Write the editor's definition to the file")
                .clicked()
            {
                let path = g.path.trim().to_string();
                note = Some(
                    std::fs::write(&path, format!("{}\n", self.workflows.text))
                        .map(|()| format!("written to {path}"))
                        .map_err(|e| format!("cannot write {path}: {e}")),
                );
            }
            if ui
                .small_button("Copy JSON")
                .on_hover_text("Copy the definition to the clipboard")
                .clicked()
            {
                ui.ctx().copy_text(self.workflows.text.clone());
                note = Some(Ok("copied".to_string()));
            }
            if let Some(n) = note {
                self.workflows.graph.file_note = Some(n);
            }
            match &self.workflows.graph.file_note {
                Some(Ok(s)) => {
                    ui.colored_label(GREEN, s);
                }
                Some(Err(e)) => {
                    ui.colored_label(RED, e);
                }
                None => {}
            }
        });
    }

    /// Add a step of `op` at `at` (canvas coordinates), or below the graph.
    fn graph_add(&mut self, op: &str, at: Option<[f32; 2]>) {
        self.graph_sync();
        let Some(mut d) = self.workflows.graph.doc.clone() else {
            return;
        };
        let at = at.unwrap_or_else(|| {
            let p = g::positions(&d);
            let y = p.iter().map(|p| p[1]).fold(-g::NODE_H - g::GAP_Y, f32::max);
            [0.0, y + g::NODE_H + g::GAP_Y]
        });
        let i = g::add(&mut d, op, at);
        self.workflows.graph.selected = Some(i);
        self.graph_commit(d);
    }

    /// The canvas with the inspector beside it.
    pub(super) fn graph_view(&mut self, ui: &mut egui::Ui) {
        self.graph_sync();
        // The typed data-port catalogue, fetched once from the daemon.
        if !self.workflows.graph.ports_requested && self.backend.is_connected() {
            self.workflows.graph.ports_requested = true;
            self.backend.workflow_ports();
        }
        if let Some(e) = self.workflows.graph.parse_error.clone() {
            ui.colored_label(RED, format!("The graph needs valid JSON: {e}"));
            if ui.button("Edit as JSON").clicked() {
                self.workflows.graph.json = true;
            }
            return;
        }
        // Never more than half the width: a stored size from a wider
        // window (or a drag) must not leave the canvas no room at all.
        let half = (ui.available_width() * 0.5).max(220.0);
        crate::panes::Pane::right("workflows-inspector")
            .resizable(true)
            .default_size(320.0_f32.min(half))
            .min_size(220.0_f32.min(half))
            .max_size(half)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("workflows-inspector-scroll")
                    .auto_shrink(false)
                    .show(ui, |ui| self.graph_inspector(ui));
            });
        self.graph_canvas(ui);
    }

    fn graph_canvas(&mut self, ui: &mut egui::Ui) {
        let Some(mut doc) = self.workflows.graph.doc.clone() else {
            return;
        };
        let trace = self.graph_trace();
        let rect = ui.available_rect_before_wrap();
        let bg = ui.allocate_rect(rect, Sense::click_and_drag());
        let painter = ui.painter_at(rect);
        let visuals = ui.visuals().clone();
        painter.rect_filled(rect, 0.0, visuals.extreme_bg_color);

        let n = g::steps(&doc).len();
        let pos = g::positions(&doc);
        let ov = g::overlay(n, &trace);
        let at = self.workflows.graph.session.as_ref().and_then(Session::at);
        let zf = z(1.0);
        let gs = &mut self.workflows.graph;

        // Fit once: the whole graph in view, zoomed out if needed.
        if !gs.fitted && rect.width() > 10.0 {
            gs.fitted = true;
            if n > 0 {
                let (mut lo, mut hi) = (pos2(f32::MAX, f32::MAX), pos2(f32::MIN, f32::MIN));
                for p in &pos {
                    lo = lo.min(pos2(p[0], p[1]));
                    hi = hi.max(pos2(p[0] + g::NODE_W, p[1] + g::NODE_H));
                }
                let size = (hi - lo) * zf + vec2(60.0, 60.0);
                gs.zoom = (rect.width() / size.x)
                    .min(rect.height() / size.y)
                    .clamp(0.3, 1.0);
                gs.pan = vec2(30.0, 30.0) - lo.to_vec2() * zf * gs.zoom;
            }
        }
        let s = gs.zoom * zf;
        let origin = rect.min + gs.pan;
        let to_screen = |p: [f32; 2]| origin + vec2(p[0], p[1]) * s;
        let to_canvas = |p: Pos2| {
            let v = (p - origin) / s;
            [v.x, v.y]
        };
        let node_rect =
            |i: usize| Rect::from_min_size(to_screen(pos[i]), vec2(g::NODE_W, g::NODE_H) * s);
        let input_at = |i: usize| node_rect(i).center_top();
        let out_at = |i: usize, port: Port| {
            let ports = g::ports(g::op_of(&g::steps(&doc)[i]));
            let k = ports.iter().position(|p| *p == port).unwrap_or(0);
            let r = node_rect(i);
            let x = r.left() + r.width() * (k as f32 + 1.0) / (ports.len() as f32 + 1.0);
            pos2(x, r.bottom())
        };
        let side = (g::NODE_W * 0.75) * s;
        // Typed data ports sit on the left (inputs) and right (outputs)
        // edges, spread down the node; the control-flow ports stay top and
        // bottom. The catalogue is the daemon's (empty until it arrives).
        let cat = gs.ports.clone();
        let data_port_at = |i: usize, k: usize, cnt: usize, right: bool| {
            let r = node_rect(i);
            let y = r.top() + r.height() * (k as f32 + 1.0) / (cnt as f32 + 1.0);
            pos2(if right { r.right() } else { r.left() }, y)
        };

        // Pan: drag the background, or scroll.
        if bg.dragged() && gs.wire.is_none() {
            gs.pan += bg.drag_delta();
        }
        if bg.hovered() {
            let d = ui.input(|i| i.smooth_scroll_delta);
            if !ui.input(|i| i.modifiers.command) {
                gs.pan += d;
            }
        }
        if bg.clicked() {
            gs.selected = None;
        }

        // A step dropped from the palette.
        let released = ui.input(|i| i.pointer.any_released());
        let pointer = ui.input(|i| i.pointer.interact_pos());
        let mut dropped: Option<(String, [f32; 2])> = None;
        if released
            && let Some(p) = pointer
            && rect.contains(p)
            && let Some(op) = egui::DragAndDrop::take_payload::<String>(ui.ctx())
        {
            let c = to_canvas(p);
            dropped = Some((
                (*op).clone(),
                [c[0] - g::NODE_W / 2.0, c[1] - g::NODE_H / 2.0],
            ));
        }

        // Wires.
        let stroke_w = (1.6 * s).max(1.0);
        for e in g::edges(&doc) {
            let a = out_at(e.from, e.port);
            match e.to {
                Some(t) if t < n => {
                    let b = input_at(t);
                    let taken = ov.taken.contains(&(e.from, t));
                    let color = if taken { GREEN } else { port_color(e.port) };
                    let width = if taken { stroke_w * 2.0 } else { stroke_w };
                    draw_wire(
                        &painter,
                        &wire_points(a, b, side),
                        Stroke::new(
                            width,
                            color.gamma_multiply(if e.implicit { 0.7 } else { 1.0 }),
                        ),
                        e.implicit,
                    );
                }
                _ if e.dangling => {
                    painter.line_segment([a, a + vec2(0.0, 20.0 * s)], Stroke::new(stroke_w, RED));
                    painter.text(
                        a + vec2(0.0, 22.0 * s),
                        egui::Align2::CENTER_TOP,
                        "?",
                        crate::fonts::code(12.0 * s),
                        RED,
                    );
                }
                _ => {}
            }
        }
        // Where a step whose `if` does not hold goes.
        for sk in g::skips(&doc) {
            if let Some(t) = sk.to.filter(|t| *t < n) {
                let a = node_rect(sk.from).left_bottom() + vec2(10.0 * s, 0.0);
                let b = node_rect(t).left_top() + vec2(10.0 * s, 0.0);
                painter.extend(Shape::dashed_line(
                    &[a, b],
                    Stroke::new(1.0, visuals.weak_text_color()),
                    3.0,
                    4.0,
                ));
            }
        }

        // Data connections (DP3): a wire from one step's output port to
        // another's input port, drawn sideways in one colour.
        if !cat.is_empty() {
            for e in g2::data_edges(&doc) {
                if e.from >= n || e.to >= n {
                    continue;
                }
                let outs = cat.outputs(g::op_of(&g::steps(&doc)[e.from]));
                let ins = cat.inputs(g::op_of(&g::steps(&doc)[e.to]));
                let (Some(fk), Some(tk)) = (
                    outs.iter().position(|p| p.name == e.from_port),
                    ins.iter().position(|p| p.name == e.to_port),
                ) else {
                    continue;
                };
                let a = data_port_at(e.from, fk, outs.len(), true);
                let b = data_port_at(e.to, tk, ins.len(), false);
                draw_wire(
                    &painter,
                    &wire_points_h(a, b),
                    Stroke::new(stroke_w, DATA_WIRE),
                    false,
                );
            }
        }

        // Nodes.
        let mut moved: Option<(usize, [f32; 2])> = None;
        let mut clicked: Option<usize> = None;
        let mut toggle_bp: Option<usize> = None;
        let mut delete: Option<usize> = None;
        let mut start_wire: Option<(usize, Port)> = None;
        let mut cut_wire: Option<(usize, Port)> = None;
        let mut start_data: Option<(usize, String)> = None;
        let mut cut_data: Option<(usize, String)> = None;
        let mut data_in_rects: Vec<(usize, String, Rect)> = Vec::new();
        for (i, step) in g::steps(&doc).iter().enumerate() {
            let op = g::op_of(step);
            let r = node_rect(i);
            let resp = ui.interact(
                r,
                ui.scope_id().with(("wf-node", i)),
                Sense::click_and_drag(),
            );
            if resp.dragged() {
                let d = resp.drag_delta() / s;
                moved = Some((i, [pos[i][0] + d.x, pos[i][1] + d.y]));
            }
            if resp.clicked() {
                clicked = Some(i);
            }
            if resp.double_clicked() {
                toggle_bp = Some(i);
            }
            resp.context_menu(|ui| {
                if ui.button("Toggle breakpoint").clicked() {
                    toggle_bp = Some(i);
                    ui.close();
                }
                if ui.button(RichText::new("Delete step").color(RED)).clicked() {
                    delete = Some(i);
                    ui.close();
                }
            });
            let selected = gs.selected == Some(i);
            let state = ov.last[i];
            let border = if at == Some(i) {
                Stroke::new(3.0 * s, AMBER)
            } else if selected {
                Stroke::new(2.5 * s, visuals.selection.stroke.color)
            } else {
                match state {
                    Some(NodeState::Failed) => Stroke::new(2.0 * s, RED),
                    Some(NodeState::Ran) => Stroke::new(2.0 * s, GREEN),
                    _ => Stroke::new(1.0, visuals.widgets.noninteractive.bg_stroke.color),
                }
            };
            let fill = if state == Some(NodeState::Skipped) {
                visuals.faint_bg_color
            } else {
                visuals.panel_fill
            };
            let corner = 6.0 * s;
            painter.rect_filled(r, corner, fill);
            let head = Rect::from_min_size(r.min, vec2(r.width(), 20.0 * s));
            painter.rect_filled(
                head,
                egui::CornerRadius {
                    nw: corner as u8,
                    ne: corner as u8,
                    sw: 0,
                    se: 0,
                },
                op_color(op),
            );
            painter.rect_stroke(r, corner, border, StrokeKind::Outside);
            let lbl = g::label(step, i);
            painter.text(
                head.left_center() + vec2(8.0 * s, 0.0),
                egui::Align2::LEFT_CENTER,
                format!("{lbl}  ·  {op}"),
                crate::fonts::body(12.0 * s),
                Color32::WHITE,
            );
            if ov.runs[i] > 1 {
                painter.text(
                    head.right_center() - vec2(8.0 * s, 0.0),
                    egui::Align2::RIGHT_CENTER,
                    format!("×{}", ov.runs[i]),
                    crate::fonts::body(11.0 * s),
                    Color32::WHITE,
                );
            }
            let clip = painter.with_clip_rect(r.shrink(2.0));
            clip.text(
                pos2(r.left() + 8.0 * s, head.bottom() + 12.0 * s),
                egui::Align2::LEFT_CENTER,
                g::summary(step),
                crate::fonts::code(11.0 * s),
                visuals.text_color(),
            );
            if step["if"].is_object() {
                clip.text(
                    pos2(r.left() + 8.0 * s, head.bottom() + 30.0 * s),
                    egui::Align2::LEFT_CENTER,
                    format!("if {}", g::cond_text(&step["if"])),
                    crate::fonts::code(10.5 * s),
                    AMBER,
                );
            }
            if gs.breakpoints.contains(&i) {
                painter.circle_filled(r.left_top() + vec2(0.0, 0.0), 6.0 * s, RED);
            }
            if state == Some(NodeState::Skipped) {
                painter.text(
                    r.right_bottom() - vec2(6.0 * s, 4.0 * s),
                    egui::Align2::RIGHT_BOTTOM,
                    "skipped",
                    crate::fonts::body(10.0 * s),
                    visuals.weak_text_color(),
                );
            }
            // The input port.
            painter.circle_filled(input_at(i), 4.5 * s, visuals.text_color());
            // Output ports: drag to wire, right-click to cut.
            for &port in g::ports(op) {
                let p = out_at(i, port);
                let pr = Rect::from_center_size(p, vec2(14.0, 14.0) * s.max(0.8));
                let presp = ui.interact(
                    pr,
                    ui.scope_id().with(("wf-port", i, port)),
                    Sense::click_and_drag(),
                );
                let hot = presp.hovered() || presp.dragged();
                painter.circle_filled(p, if hot { 6.5 } else { 5.0 } * s, port_color(port));
                if g::ports(op).len() > 1 {
                    painter.text(
                        p + vec2(8.0 * s, 3.0 * s),
                        egui::Align2::LEFT_TOP,
                        port.name(),
                        crate::fonts::body(10.0 * s),
                        port_color(port),
                    );
                }
                if presp.drag_started() {
                    start_wire = Some((i, port));
                }
                let presp = presp.on_hover_text(format!(
                    "{}: drag to a step to connect; right-click to clear",
                    port.name()
                ));
                if presp.secondary_clicked() {
                    cut_wire = Some((i, port));
                }
            }
            // Typed data ports (DP3): inputs on the left edge, outputs on
            // the right. Names show when the node is hovered or selected so
            // the canvas stays clean otherwise.
            let labels = (resp.hovered() || selected) && s >= 0.5;
            let ins = cat.inputs(op);
            for (k, dp) in ins.iter().enumerate() {
                let p = data_port_at(i, k, ins.len(), false);
                let pr = Rect::from_center_size(p, vec2(12.0, 12.0) * s.max(0.8));
                let dresp = ui.interact(
                    pr,
                    ui.scope_id().with(("wf-din", i, k)),
                    Sense::click_and_drag(),
                );
                let wired = g2::input_wired(&doc, i, &dp.name);
                let hot = dresp.hovered() || gs.data_wire.is_some();
                painter.circle_filled(p, if hot { 5.5 } else { 4.0 } * s, DATA_WIRE);
                if !wired {
                    painter.circle_filled(p, 2.0 * s, visuals.panel_fill);
                }
                if labels {
                    painter.text(
                        p + vec2(7.0 * s, 0.0),
                        egui::Align2::LEFT_CENTER,
                        &dp.name,
                        crate::fonts::body(9.5 * s),
                        DATA_WIRE,
                    );
                }
                data_in_rects.push((i, dp.name.clone(), pr));
                let dresp = dresp.on_hover_text(format!(
                    "{} ({}) — data input; drop a data output here, right-click to clear",
                    dp.name, dp.ty
                ));
                if dresp.secondary_clicked() && wired {
                    cut_data = Some((i, dp.name.clone()));
                }
            }
            let outs = cat.outputs(op);
            for (k, dp) in outs.iter().enumerate() {
                let p = data_port_at(i, k, outs.len(), true);
                let pr = Rect::from_center_size(p, vec2(12.0, 12.0) * s.max(0.8));
                let dresp = ui.interact(
                    pr,
                    ui.scope_id().with(("wf-dout", i, k)),
                    Sense::click_and_drag(),
                );
                let hot = dresp.hovered() || dresp.dragged();
                painter.circle_filled(p, if hot { 6.0 } else { 4.5 } * s, DATA_WIRE);
                if labels {
                    painter.text(
                        p - vec2(7.0 * s, 0.0),
                        egui::Align2::RIGHT_CENTER,
                        &dp.name,
                        crate::fonts::body(9.5 * s),
                        DATA_WIRE,
                    );
                }
                if dresp.drag_started() {
                    start_data = Some((i, dp.name.clone()));
                }
                dresp.on_hover_text(format!(
                    "{} ({}) — data output; drag to a data input",
                    dp.name, dp.ty
                ));
            }
        }

        // A wire being drawn.
        if let Some(w) = start_wire {
            gs.wire = Some(w);
        }
        if let Some((from, port)) = gs.wire {
            if let Some(p) = pointer {
                draw_wire(
                    &painter,
                    &wire_points(out_at(from, port), p, side),
                    Stroke::new(stroke_w * 1.5, port_color(port)),
                    false,
                );
            }
            if released {
                gs.wire = None;
                if let Some(p) = pointer
                    && let Some(t) = (0..n).find(|t| node_rect(*t).contains(p))
                {
                    match g::connect(&mut doc, from, port, t) {
                        Ok(()) => {
                            self.graph_commit(doc);
                            return;
                        }
                        Err(e) => self.workflows.graph.field_error = Some(e),
                    }
                }
            }
        }

        // A data wire being drawn (DP3). A fresh borrow: the block above
        // writes `self.workflows.graph` through method calls.
        let gs = &mut self.workflows.graph;
        if let Some(w) = start_data {
            gs.data_wire = Some(w);
        }
        if let Some((from, port)) = gs.data_wire.clone() {
            let outs = cat.outputs(g::op_of(&g::steps(&doc)[from]));
            let fk = outs.iter().position(|p| p.name == port).unwrap_or(0);
            let a = data_port_at(from, fk, outs.len(), true);
            if let Some(p) = pointer {
                draw_wire(
                    &painter,
                    &wire_points_h(a, p),
                    Stroke::new(stroke_w * 1.5, DATA_WIRE),
                    false,
                );
            }
            if released {
                gs.data_wire = None;
                if let Some(p) = pointer
                    && let Some((ti, tport, _)) =
                        data_in_rects.iter().find(|(_, _, r)| r.contains(p))
                {
                    match g2::data_connect(&mut doc, &cat, from, &port, *ti, tport) {
                        Ok(()) => {
                            self.graph_commit(doc);
                            return;
                        }
                        Err(e) => self.workflows.graph.field_error = Some(e),
                    }
                }
            }
        }
        let gs = &mut self.workflows.graph;
        if n == 0 {
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "Drag a step here from the Add row",
                crate::fonts::body(14.0),
                visuals.weak_text_color(),
            );
        }
        if let Some(i) = clicked {
            gs.selected = Some(i);
        }
        if let Some(i) = toggle_bp {
            self.graph_toggle_breakpoint(i);
        }
        if let Some((i, p)) = moved {
            g::set_pos(&mut doc, i, p);
            self.workflows.graph.selected = Some(i);
            self.graph_commit(doc);
            return;
        }
        if let Some((i, port)) = cut_wire
            && g::disconnect(&mut doc, i, port).is_ok()
        {
            self.graph_commit(doc);
            return;
        }
        if let Some((i, port)) = cut_data
            && g2::data_disconnect(&mut doc, i, &port)
        {
            self.graph_commit(doc);
            return;
        }
        if let Some(i) = delete {
            g::remove(&mut doc, i);
            let gs = &mut self.workflows.graph;
            gs.selected = None;
            gs.breakpoints = gs
                .breakpoints
                .iter()
                .filter(|b| **b != i)
                .map(|b| if *b > i { b - 1 } else { *b })
                .collect();
            self.graph_commit(doc);
            return;
        }
        if let Some((op, at)) = dropped {
            let i = g::add(&mut doc, &op, at);
            self.workflows.graph.selected = Some(i);
            self.graph_commit(doc);
        }
    }

    /// The selected step: its id, condition, fields, jumps, and what it read
    /// and wrote in the last run.
    fn graph_inspector(&mut self, ui: &mut egui::Ui) {
        let Some(doc) = self.workflows.graph.doc.clone() else {
            return;
        };
        let Some(i) = self
            .workflows
            .graph
            .selected
            .filter(|i| *i < g::steps(&doc).len())
        else {
            ui.heading("Inspector");
            ui.weak(
                "Click a step to edit it. Drag a step from the Add row onto the canvas; drag \
                 from a port at a step's foot to another step to connect them; right-click a \
                 port to clear its jump. Drag a data output (right edge) onto a data input \
                 (left edge) to wire values between steps. Double-click a step to set a \
                 breakpoint.",
            );
            if let Some(e) = &self.workflows.graph.field_error {
                ui.colored_label(RED, e);
            }
            ui.separator();
            if let Some(d) = self.graph_settings(ui, &doc) {
                self.graph_commit(d);
            }
            ui.separator();
            self.graph_variables(ui);
            return;
        };
        let step = g::steps(&doc)[i].clone();
        let op = g::op_of(&step).to_string();
        {
            let gs = &mut self.workflows.graph;
            if gs.buf_for != Some(i) {
                gs.buf_for = Some(i);
                gs.buf.clear();
                gs.field_error = None;
                gs.rename = step["id"].as_str().unwrap_or_default().to_string();
            }
        }
        ui.horizontal(|ui| {
            ui.heading(g::label(&step, i));
            ui.colored_label(op_color(&op), &op);
        });
        let mut new_doc: Option<Value> = None;
        // The id.
        ui.horizontal(|ui| {
            ui.label("Id")
                .on_hover_text("Jumps and breakpoints name steps by id");
            let gs = &mut self.workflows.graph;
            ui.add(egui::TextEdit::singleline(&mut gs.rename).desired_width(z(140.0)));
            if ui.small_button("Rename").clicked() {
                let mut d = doc.clone();
                match g::rename(&mut d, i, gs.rename.trim()) {
                    Ok(()) => new_doc = Some(d),
                    Err(e) => gs.field_error = Some(e),
                }
            }
        });
        let mut bp = self.workflows.graph.breakpoints.contains(&i);
        let toggle = ui
            .checkbox(&mut bp, "Breakpoint")
            .on_hover_text("Pause the run before this step")
            .changed();
        // The condition the step runs under.
        ui.separator();
        let has_if = step["if"].is_object();
        let mut on = has_if;
        if ui
            .checkbox(&mut on, "Only when…")
            .on_hover_text("The step runs only when its condition holds; else it is skipped")
            .changed()
        {
            let mut d = doc.clone();
            g::set_if(
                &mut d,
                i,
                on.then(|| json!({"var": "reply.status", "equals": "200"})),
            );
            new_doc = Some(d);
        }
        if has_if && let Some(c) = self.graph_condition(ui, "if", &step["if"]) {
            let mut d = doc.clone();
            g::set_if(&mut d, i, Some(c));
            new_doc = Some(d);
        }
        // The op's fields.
        ui.separator();
        for f in g::fields(&op) {
            let label = if f.required {
                format!("{} *", f.key)
            } else {
                f.key.to_string()
            };
            let lr = ui.label(RichText::new(label).strong());
            if !f.help.is_empty() {
                lr.on_hover_text(f.help);
            }
            match f.kind {
                FieldKind::Condition => {
                    if let Some(c) = self.graph_condition(ui, f.key, &step[f.key]) {
                        let mut d = doc.clone();
                        d["steps"][i][f.key] = c;
                        new_doc = Some(d);
                    }
                }
                FieldKind::Bool => {
                    let mut b = step[f.key].as_bool().unwrap_or(false);
                    if ui.checkbox(&mut b, f.help).changed() {
                        let mut d = doc.clone();
                        let _ = g::set_field(&mut d, i, f, if b { "true" } else { "false" });
                        new_doc = Some(d);
                    }
                }
                FieldKind::Choice(options) => {
                    let cur = step[f.key].as_str().unwrap_or("").to_string();
                    let mut pick = cur.clone();
                    egui::ComboBox::from_id_salt(("wf-choice", i, f.key))
                        .selected_text(if cur.is_empty() { "(default)" } else { &cur })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut pick, String::new(), "(default)");
                            for o in options {
                                ui.selectable_value(&mut pick, o.to_string(), *o);
                            }
                        });
                    if pick != cur {
                        let mut d = doc.clone();
                        if g::set_field(&mut d, i, f, &pick).is_ok() {
                            new_doc = Some(d);
                        }
                    }
                }
                kind => {
                    let gs = &mut self.workflows.graph;
                    let text = gs
                        .buf
                        .entry(f.key.to_string())
                        .or_insert_with(|| g::field_text(&step, f).unwrap_or_default());
                    let multi = matches!(kind, FieldKind::Multiline | FieldKind::Lines);
                    let edit = if multi {
                        egui::TextEdit::multiline(text)
                            .font(crate::fonts::code(12.0))
                            .desired_rows(if kind == FieldKind::Lines { 3 } else { 2 })
                            .desired_width(f32::INFINITY)
                    } else {
                        egui::TextEdit::singleline(text)
                            .font(crate::fonts::code(12.0))
                            .desired_width(f32::INFINITY)
                    };
                    if ui.add(edit).changed() {
                        let mut d = doc.clone();
                        match g::set_field(&mut d, i, f, text) {
                            Ok(()) => {
                                gs.field_error = None;
                                new_doc = Some(d);
                            }
                            Err(e) => gs.field_error = Some(format!("{}: {e}", f.key)),
                        }
                    }
                }
            }
        }
        if let Some(e) = &self.workflows.graph.field_error {
            ui.colored_label(RED, e);
        }
        // The jumps.
        let ports = g::ports(&op);
        if !ports.is_empty() {
            ui.separator();
            ui.label(RichText::new("Goes to").strong());
            let steps = g::steps(&doc);
            for e in g::edges(&doc).into_iter().filter(|e| e.from == i) {
                ui.horizontal(|ui| {
                    ui.colored_label(port_color(e.port), e.port.name());
                    let cur = match e.to {
                        Some(t) if t < steps.len() => {
                            let l = g::label(&steps[t], t);
                            if e.implicit {
                                format!("{l} (the next step)")
                            } else {
                                l
                            }
                        }
                        _ if e.dangling => "a missing step".into(),
                        _ => "the end".into(),
                    };
                    egui::ComboBox::from_id_salt(("wf-jump", i, e.port))
                        .selected_text(cur)
                        .show_ui(ui, |ui| {
                            if ui.selectable_label(false, "(default)").clicked() {
                                let mut d = doc.clone();
                                if g::disconnect(&mut d, i, e.port).is_ok() {
                                    new_doc = Some(d);
                                }
                            }
                            for (t, s) in steps.iter().enumerate() {
                                if t == i && e.port != Port::Body {
                                    continue;
                                }
                                if ui
                                    .selectable_label(e.to == Some(t), g::label(s, t))
                                    .clicked()
                                {
                                    let mut d = doc.clone();
                                    match g::connect(&mut d, i, e.port, t) {
                                        Ok(()) => new_doc = Some(d),
                                        Err(err) => self.workflows.graph.field_error = Some(err),
                                    }
                                }
                            }
                        });
                });
            }
        }
        // What it read and wrote.
        let trace = self.graph_trace();
        let ov = g::overlay(g::steps(&doc).len(), &trace);
        ui.separator();
        ui.label(RichText::new("Last run").strong());
        match ov
            .entry
            .get(i)
            .copied()
            .flatten()
            .and_then(|k| trace.get(k))
        {
            None => {
                ui.weak("Not run yet. Run live or debug to see its inputs and outputs.");
            }
            Some(t) => {
                ui.horizontal(|ui| {
                    ui.weak(format!(
                        "pass {} · {} µs",
                        ov.runs[i],
                        t["elapsed_us"].as_u64().unwrap_or(0)
                    ));
                    if t["skipped"].as_bool().unwrap_or(false) {
                        ui.weak("skipped");
                    }
                });
                if let Some(e) = t["error"].as_str() {
                    ui.colored_label(RED, e);
                }
                var_table(ui, ("wf-in", i), "Read", &t["inputs"]);
                var_table(ui, ("wf-out", i), "Wrote", &t["outputs"]);
                if let Some(k) = t["send"].as_u64() {
                    let sends = self.graph_sends();
                    if let Some(f) = sends.get(k as usize).and_then(|s| s["flow_id"].as_i64())
                        && ui.button(format!("Open flow {f} in History")).clicked()
                    {
                        self.open_in_history(f);
                    }
                }
            }
        }
        ui.separator();
        self.graph_variables(ui);
        if toggle {
            self.graph_toggle_breakpoint(i);
        }
        if let Some(d) = new_doc {
            let keep = self.workflows.graph.buf.clone();
            self.graph_commit(d);
            // Keep what is being typed (it reads back the same).
            let gs = &mut self.workflows.graph;
            gs.buf = keep;
            gs.buf_for = Some(i);
        }
    }

    /// The workflow's own settings: its request budget and execution
    /// policy (docs/WORKFLOWS.md "Execution policy"). Returns the changed
    /// definition.
    fn graph_settings(&mut self, ui: &mut egui::Ui, doc: &Value) -> Option<Value> {
        let mut out: Option<Value> = None;
        let mut edit = |f: &dyn Fn(&mut Value)| {
            let mut d = out.clone().unwrap_or_else(|| doc.clone());
            f(&mut d);
            out = Some(d);
        };
        ui.label(RichText::new("Workflow settings").strong());
        ui.horizontal(|ui| {
            let mut n = doc["max_sends"].as_u64().unwrap_or(0);
            ui.label("Max sends").on_hover_text(
                "Requests the workflow may send (job steps' requests count too); 0 = it never sends",
            );
            if ui
                .add(egui::DragValue::new(&mut n).range(0..=100_000))
                .changed()
            {
                edit(&|d| d["max_sends"] = json!(n));
            }
        });
        let own = doc["policy"].is_object();
        let p = g::policy(doc);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Execution policy").strong())
                .on_hover_text(
                    "Limits every run: requests, rate, hosts, methods, tools, a daily cap, \
                     time, and when an agent's or background run waits for approval. \
                     Widening it (methods beyond GET, HEAD, OPTIONS, or any tool) is for a \
                     person to save.",
                );
            if own {
                if ui
                    .small_button("Use defaults")
                    .on_hover_text("Take the policy block off: GET, HEAD and OPTIONS only")
                    .clicked()
                {
                    edit(&|d| {
                        if let Some(o) = d.as_object_mut() {
                            o.remove("policy");
                        }
                    });
                }
            } else {
                ui.weak("defaults");
            }
        });
        egui::Grid::new("wf-policy")
            .num_columns(2)
            .spacing([z(8.0), z(4.0)])
            .show(ui, |ui| {
                ui.label("Approval").on_hover_text(
                    "always: agents' and background runs wait for a person. over_budget: \
                     background runs wait when their budget exceeds what is left of the daily \
                     cap. never: they run (still within the cap).",
                );
                let cur = p["approval"].as_str().unwrap_or("always").to_string();
                let mut pick = cur.clone();
                egui::ComboBox::from_id_salt("wf-approval")
                    .selected_text(&cur)
                    .show_ui(ui, |ui| {
                        for o in ["always", "over_budget", "never"] {
                            ui.selectable_value(&mut pick, o.to_string(), o);
                        }
                    });
                if pick != cur {
                    edit(&|d| g::set_policy_key(d, "approval", Some(json!(pick))));
                }
                ui.end_row();
                for (key, label, max, help) in [
                    (
                        "max_requests",
                        "Max requests",
                        100_000u64,
                        "Requests per run (the smaller of this and max sends)",
                    ),
                    (
                        "daily_cap",
                        "Daily cap",
                        10_000_000,
                        "Requests per UTC day, all runs of this workflow together",
                    ),
                    ("max_minutes", "Max minutes", 1440, "Wall clock per run"),
                ] {
                    ui.label(label).on_hover_text(help);
                    let mut n = p[key].as_u64().unwrap_or(0);
                    if ui
                        .add(egui::DragValue::new(&mut n).range(1..=max))
                        .changed()
                    {
                        edit(&|d| g::set_policy_key(d, key, Some(json!(n))));
                    }
                    ui.end_row();
                }
                ui.label("Rate").on_hover_text("Requests per second");
                let mut r = p["rate"].as_f64().unwrap_or(5.0);
                if ui
                    .add(egui::DragValue::new(&mut r).range(0.1..=1000.0).speed(0.1))
                    .changed()
                {
                    edit(&|d| g::set_policy_key(d, "rate", Some(json!(r))));
                }
                ui.end_row();
            });
        let has = |key: &str, item: &str| {
            p[key]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == item))
        };
        ui.label("Methods")
            .on_hover_text("Request methods a send may use; others are refused and counted");
        ui.horizontal_wrapped(|ui| {
            for m in g::POLICY_METHODS {
                let mut on = has("methods", m);
                if ui.checkbox(&mut on, *m).changed() {
                    edit(&|d| g::toggle_policy_item(d, "methods", m, on, g::POLICY_METHODS));
                }
            }
        });
        ui.label("Tools").on_hover_text("Tools job steps may start");
        ui.horizontal_wrapped(|ui| {
            for t in g::JOB_TOOLS {
                let mut on = has("tools", t);
                if ui.checkbox(&mut on, *t).changed() {
                    edit(&|d| g::toggle_policy_item(d, "tools", t, on, g::JOB_TOOLS));
                }
            }
        });
        ui.label("Hosts")
            .on_hover_text("One per line: name, *.domain or *; empty: every host in scope");
        let gs = &mut self.workflows.graph;
        if gs.hosts_for.as_deref() != Some(&doc.to_string()) {
            gs.hosts_buf = p["hosts"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
        }
        if ui
            .add(
                egui::TextEdit::multiline(&mut gs.hosts_buf)
                    .font(crate::fonts::code(12.0))
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .hint_text("every host in scope"),
            )
            .changed()
        {
            let hosts: Vec<String> = gs
                .hosts_buf
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect();
            edit(&|d| g::set_policy_key(d, "hosts", (!hosts.is_empty()).then(|| json!(hosts))));
        }
        let mut stop = p["stop_on_refusal"].as_bool().unwrap_or(false);
        if ui
            .checkbox(&mut stop, "Stop on refusal")
            .on_hover_text("End the run at the first request the policy refuses")
            .changed()
        {
            edit(&|d| g::set_policy_key(d, "stop_on_refusal", stop.then_some(Value::Bool(true))));
        }
        // The hosts text follows the definition it was read from.
        let gs = &mut self.workflows.graph;
        gs.hosts_for = Some(out.as_ref().unwrap_or(doc).to_string());
        out
    }

    fn graph_sends(&self) -> Vec<Value> {
        let w = &self.workflows;
        if let Some(s) = &w.graph.session
            && !s.finished()
        {
            return s.view["sends"].as_array().cloned().unwrap_or_default();
        }
        w.report
            .as_ref()
            .and_then(|r| r["report"]["sends"].as_array().cloned())
            .unwrap_or_default()
    }

    /// The live session's variables.
    fn graph_variables(&mut self, ui: &mut egui::Ui) {
        let Some(s) = &self.workflows.graph.session else {
            ui.weak("Variables show here while a run is live or paused.");
            return;
        };
        ui.label(RichText::new("Variables").strong());
        var_table(ui, "wf-vars", "", &s.view["vars"]);
        let log = s.view["log"].as_array().cloned().unwrap_or_default();
        if !log.is_empty() {
            ui.label(RichText::new("Log").strong());
            for l in log.iter().rev().take(20).rev() {
                ui.monospace(l.as_str().unwrap_or_default());
            }
        }
    }

    /// The condition builder: one test, or the JSON of a compound one.
    /// Returns the new condition when it changed.
    fn graph_condition(&mut self, ui: &mut egui::Ui, key: &str, c: &Value) -> Option<Value> {
        let gs = &mut self.workflows.graph;
        let simple = g::simple_test(c);
        let mut out = None;
        match simple {
            Some((var, test, value, ic)) => {
                let (mut var2, mut test2, mut ic2) = (var.clone(), test.clone(), ic);
                let vbuf = gs
                    .buf
                    .entry(format!("{key}.value"))
                    .or_insert_with(|| value.clone());
                let mut changed = false;
                ui.horizontal_wrapped(|ui| {
                    changed |= ui
                        .add(
                            egui::TextEdit::singleline(&mut var2)
                                .desired_width(z(110.0))
                                .hint_text("variable"),
                        )
                        .changed();
                    egui::ComboBox::from_id_salt(("wf-test", key))
                        .selected_text(
                            g::TESTS
                                .iter()
                                .find(|(k, _)| *k == test2)
                                .map_or(test2.as_str(), |(_, s)| s),
                        )
                        .show_ui(ui, |ui| {
                            for (k, s) in g::TESTS {
                                if ui.selectable_value(&mut test2, k.to_string(), *s).changed() {
                                    changed = true;
                                }
                            }
                        });
                    if test2 != "exists" {
                        changed |= ui
                            .add(
                                egui::TextEdit::singleline(vbuf)
                                    .desired_width(z(110.0))
                                    .hint_text("value"),
                            )
                            .changed();
                        changed |= ui.checkbox(&mut ic2, "ignore case").changed();
                    }
                });
                if changed {
                    match g::make_test(&var2, &test2, vbuf, ic2) {
                        Ok(c) => {
                            gs.field_error = None;
                            out = Some(c);
                        }
                        Err(e) => gs.field_error = Some(e),
                    }
                }
                if ui
                    .small_button("Combine…")
                    .on_hover_text("Turn it into all/any of several tests (edit as JSON)")
                    .clicked()
                {
                    out = Some(json!({"all": [c.clone()]}));
                }
            }
            None => {
                ui.weak(g::cond_text(c));
                let jb = gs
                    .buf
                    .entry(format!("{key}.json"))
                    .or_insert_with(|| serde_json::to_string_pretty(c).unwrap_or_default());
                if ui
                    .add(
                        egui::TextEdit::multiline(jb)
                            .font(crate::fonts::code(12.0))
                            .desired_rows(4)
                            .desired_width(f32::INFINITY),
                    )
                    .changed()
                {
                    match serde_json::from_str::<Value>(jb) {
                        Ok(v) if v.is_object() => {
                            gs.field_error = None;
                            out = Some(v);
                        }
                        _ => gs.field_error = Some(format!("{key}: not a JSON condition")),
                    }
                }
            }
        }
        out
    }
}

/// Variables (VarView JSON) as a table.
fn var_table(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    title: &str,
    vars: &Value,
) {
    let vars = vars.as_array().cloned().unwrap_or_default();
    if !title.is_empty() {
        ui.weak(title);
    }
    if vars.is_empty() {
        ui.weak("  (none)");
        return;
    }
    egui::Grid::new(id)
        .num_columns(2)
        .striped(true)
        .show(ui, |ui| {
            for v in &vars {
                let name = v["name"].as_str().unwrap_or("?");
                ui.monospace(name);
                match v["value"].as_str() {
                    None => {
                        ui.weak("not set");
                    }
                    Some(val) => {
                        let one = val.replace("\r\n", "⏎").replace('\n', "⏎");
                        let shown: String = one.chars().take(80).collect();
                        let more = one.chars().count() > 80 || v["cut"].as_bool().unwrap_or(false);
                        let r = ui.monospace(if more { format!("{shown}…") } else { shown });
                        r.on_hover_ui(|ui| {
                            ui.weak(format!("{} bytes", v["len"].as_u64().unwrap_or(0)));
                            ui.monospace(val);
                        })
                        .context_menu(|ui| {
                            if ui.button("Copy value").clicked() {
                                ui.ctx().copy_text(val.to_string());
                                ui.close();
                            }
                        });
                    }
                }
                ui.end_row();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_take_the_trace_in_pieces() {
        let mut s = Session::default();
        s.take(
            json!({"id": 3, "status": "paused", "at": {"step": 1, "label": "#2"},
            "trace_from": 0, "trace": [{"seq": 1}]}),
        );
        assert_eq!(s.id, 3);
        assert_eq!(s.at(), Some(1));
        assert_eq!(s.trace.len(), 1);
        assert!(s.view.get("trace").is_none());
        s.take(json!({"id": 3, "status": "running", "trace_from": 1, "trace": [{"seq": 2}, {"seq": 3}]}));
        assert_eq!(s.trace.len(), 3);
        assert_eq!(s.at(), None);
        // A read that starts earlier replaces what overlaps.
        s.take(json!({"id": 3, "status": "finished", "trace_from": 2, "trace": [{"seq": 9}]}));
        assert_eq!(s.trace.len(), 3);
        assert_eq!(s.trace[2]["seq"], 9);
        assert!(s.finished());
    }

    #[test]
    fn breakpoints_are_named_by_label() {
        let d = json!({"steps": [{"op": "log", "message": "a"}, {"id": "x", "op": "stop"}, {"op": "stop"}]});
        let set: BTreeSet<usize> = [0, 1, 7].into_iter().collect();
        assert_eq!(breakpoint_labels(&d, &set), vec!["#1", "x"]);
        let r = debug_start(json!({"workflow": "w"}), vec!["x".into()], true);
        assert_eq!(r["run"]["workflow"], "w");
        assert_eq!(r["breakpoints"], json!(["x"]));
        assert_eq!(r["pause"], true);
    }

    #[test]
    fn imports_take_a_definition_or_a_starter() {
        let t = import_text(r#"{"name":"a","steps":[{"op":"stop"}]}"#).unwrap();
        assert!(t.contains("\"name\": \"a\""));
        let t = import_text(r#"{"name":"b","definition":{"name":"b","steps":[]}}"#).unwrap();
        assert!(t.contains("\"steps\": []"));
        assert!(import_text("{}").is_err());
        assert!(import_text("nope").is_err());
    }
}
