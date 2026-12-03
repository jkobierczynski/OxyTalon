//! egui prototype: the two hardest OxyTalon views over synthetic data.
//!
//! `egui-trial [--view history|editor] [--bench]`

use std::ops::Range;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align2, Color32, FontId, Key, Rect, Sense, Stroke, TextFormat, Vec2, text::CCursor,
    text::CCursorRange, text::LayoutJob,
};
use trial_data::diff::{DiffRow, Kind};
use trial_data::rows::{Column, Page, PageCache, Query, RowSource, SyntheticSource};
use trial_data::{bytes, diff, samples, stats};

const ROW_H: f32 = 20.0;
const MARKER: Color32 = Color32::from_rgb(255, 150, 60);
const EDITOR_ID: &str = "raw-editor";

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    let editor = args
        .windows(2)
        .any(|w| w[0] == "--view" && w[1] == "editor");
    let bench = args.iter().any(|a| a == "--bench");
    let typing = args.iter().any(|a| a == "--bench-editor");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1400.0, 860.0])
            .with_title("OxyTalon egui trial"),
        ..Default::default()
    };
    eframe::run_native(
        "egui-trial",
        options,
        Box::new(move |cc| {
            if let Some(rs) = &cc.wgpu_render_state {
                let info = rs.adapter.get_info();
                eprintln!(
                    "renderer: wgpu {:?} {} ({:?})",
                    info.backend, info.name, info.device_type
                );
            }
            Ok(Box::new(App::new(editor || typing, bench, typing)))
        }),
    )
}

#[derive(PartialEq)]
enum View {
    History,
    Editor,
}

type PageMsg = (u64, u64, Page);

struct App {
    view: View,
    // History table.
    source: Arc<dyn RowSource>,
    cache: PageCache,
    tx: Sender<PageMsg>,
    rx: Receiver<PageMsg>,
    filter: String,
    widths: [f32; 8],
    resize_from: f32,
    selected: Option<u64>,
    bench: Option<stats::FrameLog>,
    typing: Option<stats::FrameLog>,
    ui_ms: Vec<f64>,
    frame_cpu: Vec<f64>,
    /// Whether the last drawn frame had data for every visible row.
    drawn_complete: bool,
    // Raw editor.
    sample: usize,
    bytes: Vec<u8>,
    text: String,
    sel: Range<usize>,
    push_cursor: bool,
    low_nibble: bool,
    hex_anchor: usize,
    diff: Vec<DiffRow>,
    status: String,
}

impl App {
    fn new(editor: bool, bench: bool, typing: bool) -> Self {
        let (tx, rx) = channel();
        let mut app = App {
            view: if editor { View::Editor } else { View::History },
            source: Arc::new(SyntheticSource::new(1_000_000, Duration::from_millis(4))),
            cache: PageCache::new(100, 64),
            tx,
            rx,
            filter: String::new(),
            widths: Column::ALL.map(Column::width),
            resize_from: 0.0,
            selected: None,
            bench: bench.then(|| stats::FrameLog::new("egui")),
            typing: typing.then(|| stats::FrameLog::new("egui-typing")),
            ui_ms: Vec::new(),
            frame_cpu: Vec::new(),
            drawn_complete: false,
            sample: 0,
            bytes: Vec::new(),
            text: String::new(),
            sel: 0..0,
            push_cursor: false,
            low_nibble: false,
            hex_anchor: 0,
            diff: diff::diff(samples::RESPONSE_A, samples::RESPONSE_B),
            status: String::new(),
        };
        app.load_sample(1);
        if typing {
            app.set_bytes(samples::large_request(256));
        }
        app
    }

    fn load_sample(&mut self, i: usize) {
        self.sample = i;
        self.set_bytes(samples::REQUESTS[i].bytes.to_vec());
        self.sel = 0..0;
        self.push_cursor = true;
    }

    fn set_bytes(&mut self, b: Vec<u8>) {
        self.text = bytes::encode(&b);
        self.bytes = b;
    }

    fn set_query(&mut self, sort: Column, descending: bool) {
        self.cache.set_query(Query {
            filter: self.filter.clone(),
            sort,
            descending,
        });
    }

    fn request(&mut self, ctx: &egui::Context, rows: Range<u64>) {
        for (page, offset) in self.cache.wanted(rows) {
            let (src, tx, ctx) = (self.source.clone(), self.tx.clone(), ctx.clone());
            let (query, generation, size) = (
                self.cache.query.clone(),
                self.cache.generation,
                self.cache.page_size,
            );
            std::thread::spawn(move || {
                let p = src.fetch(&query, offset, size);
                let _ = tx.send((generation, page, p));
                ctx.request_repaint();
            });
        }
    }

    fn history(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        while let Ok((generation, page, p)) = self.rx.try_recv() {
            self.cache.insert(generation, page, p);
        }
        let total = self.cache.total.unwrap_or(0);
        let q = self.cache.query.clone();
        ui.horizontal(|ui| {
            ui.label("Filter");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .desired_width(260.0)
                    .hint_text("host, path, method, status, origin ⏎"),
            );
            // Apply on Enter: each query is a full scan on the daemon.
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                self.set_query(q.sort, q.descending);
            }
            ui.separator();
            ui.label(match self.cache.total {
                Some(t) => format!("{t} flows"),
                None => "loading…".into(),
            });
            ui.separator();
            ui.label(format!("{} pages cached", self.cache.loaded_pages()));
            if let Some(id) = self.selected {
                ui.separator();
                ui.label(format!("selected #{id}"));
            }
        });
        ui.add_space(4.0);

        // Header: click to sort, drag the right edge to resize.
        let (header, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_H + 4.0), Sense::hover());
        ui.painter()
            .rect_filled(header, 0.0, ui.visuals().faint_bg_color);
        let mut x = header.left();
        for (i, col) in Column::ALL.into_iter().enumerate() {
            let cell = Rect::from_min_size(
                egui::pos2(x, header.top()),
                Vec2::new(self.widths[i], header.height()),
            );
            let r = ui.interact(cell, ui.scope_id().with(("head", i)), Sense::click());
            let arrow = if q.sort == col {
                if q.descending { " ▼" } else { " ▲" }
            } else {
                ""
            };
            ui.painter().with_clip_rect(cell).text(
                cell.left_center() + Vec2::new(6.0, 0.0),
                Align2::LEFT_CENTER,
                format!("{}{arrow}", col.title()),
                FontId::proportional(13.0),
                ui.visuals().strong_text_color(),
            );
            if r.clicked() {
                let desc = q.sort == col && !q.descending;
                self.set_query(col, desc);
            }
            let handle =
                Rect::from_x_y_ranges(cell.right() - 3.0..=cell.right() + 3.0, cell.y_range());
            let h = ui
                .interact(handle, ui.scope_id().with(("resize", i)), Sense::drag())
                .on_hover_cursor(egui::CursorIcon::ResizeColumn);
            if h.drag_started() {
                self.resize_from = self.widths[i];
            }
            if h.dragged()
                && let (Some(origin), Some(pos)) = (
                    ui.input(|inp| inp.pointer.press_origin()),
                    h.interact_pointer_pos(),
                )
            {
                self.widths[i] = (self.resize_from + pos.x - origin.x).max(30.0);
            }
            ui.painter().vline(
                cell.right(),
                cell.y_range(),
                ui.visuals().widgets.noninteractive.bg_stroke,
            );
            x += self.widths[i];
        }

        let row_total = ROW_H + ui.spacing().item_spacing.y;
        let mut area = egui::ScrollArea::vertical().auto_shrink(false);
        if let Some(log) = &mut self.bench {
            let now = Instant::now();
            match stats::bench_offset(log.elapsed(), row_total * total as f32) {
                Some((offset, phase)) => {
                    log.frame(now, phase, self.drawn_complete);
                    if !offset.is_nan() {
                        area = area.vertical_scroll_offset(offset);
                    }
                    if let Some(w) = stats::bench_width(log.elapsed()) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(
                            w, 860.0,
                        )));
                    }
                    ctx.request_repaint();
                }
                None => {
                    println!("{}", log.finish());
                    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len().max(1) as f64;
                    println!(
                        "egui: App::ui mean {:.2} ms; eframe frame cpu_usage (ui + tessellate + submit) mean {:.2} ms",
                        mean(&self.ui_ms),
                        mean(&self.frame_cpu)
                    );
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    self.bench = None;
                }
            }
        }
        let widths = self.widths;
        let mut wanted = None;
        let mut clicked = None;
        let mut placeholder = false;
        area.show_rows(ui, ROW_H, total as usize, |ui, range| {
            wanted = Some(range.start as u64..range.end as u64);
            for i in range {
                let (rect, resp) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_H), Sense::click());
                let row = self.cache.row(i as u64);
                let painter = ui.painter();
                let selected = row.is_some_and(|r| Some(r.id) == self.selected);
                if selected {
                    painter.rect_filled(rect, 0.0, ui.visuals().selection.bg_fill);
                } else if resp.hovered() {
                    painter.rect_filled(rect, 0.0, ui.visuals().widgets.hovered.weak_bg_fill);
                } else if i % 2 == 1 {
                    painter.rect_filled(rect, 0.0, ui.visuals().faint_bg_color);
                }
                let Some(row) = row else {
                    placeholder = true;
                    painter.text(
                        rect.left_center() + Vec2::new(6.0, 0.0),
                        Align2::LEFT_CENTER,
                        "…",
                        FontId::monospace(12.0),
                        ui.visuals().weak_text_color(),
                    );
                    continue;
                };
                if resp.clicked() {
                    clicked = Some(row.id);
                }
                let mut x = rect.left();
                for (c, col) in Column::ALL.into_iter().enumerate() {
                    let cell = Rect::from_min_size(
                        egui::pos2(x, rect.top()),
                        Vec2::new(widths[c] - 4.0, ROW_H),
                    );
                    let color = match (col, row.status / 100) {
                        (Column::Status, 2) => Color32::from_rgb(90, 190, 110),
                        (Column::Status, 3) => Color32::from_rgb(110, 160, 230),
                        (Column::Status, 4) => Color32::from_rgb(230, 170, 60),
                        (Column::Status, 5) => Color32::from_rgb(235, 90, 80),
                        _ => ui.visuals().text_color(),
                    };
                    painter.with_clip_rect(cell).text(
                        cell.left_center() + Vec2::new(6.0, 0.0),
                        Align2::LEFT_CENTER,
                        row.cell(col),
                        FontId::monospace(12.5),
                        color,
                    );
                    x += widths[c];
                }
            }
        });
        if let Some(id) = clicked {
            self.selected = Some(id);
        }
        if let Some(range) = wanted {
            self.drawn_complete = self.cache.total.is_some() && !placeholder;
            self.request(&ctx, range);
        } else if self.cache.total.is_none() {
            self.request(&ctx, 0..1);
        }
    }

    fn editor(&mut self, ui: &mut egui::Ui) {
        if let Some(log) = &mut self.typing {
            match stats::bench_typing(log.elapsed()) {
                Some(phase) => {
                    log.frame(Instant::now(), phase, true);
                    if phase == "typing" {
                        // One keystroke, through the same decode/encode path as a real edit.
                        let at = self
                            .text
                            .char_indices()
                            .nth(stats::TYPING_AT)
                            .map_or(0, |(b, _)| b);
                        self.text.insert(at, 'x');
                        self.bytes = bytes::decode(&self.text);
                        self.text = bytes::encode(&self.bytes);
                    }
                    ui.ctx().request_repaint();
                }
                None => {
                    println!("{} bytes in the editor\n{}", self.bytes.len(), log.finish());
                    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len().max(1) as f64;
                    println!(
                        "egui: App::ui mean {:.2} ms; eframe frame cpu_usage mean {:.2} ms",
                        mean(&self.ui_ms),
                        mean(&self.frame_cpu)
                    );
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    self.typing = None;
                }
            }
        }
        ui.horizontal(|ui| {
            ui.label("Request");
            for (i, s) in samples::REQUESTS.iter().enumerate() {
                if ui.selectable_label(self.sample == i, s.name).clicked() {
                    self.load_sample(i);
                }
            }
            ui.separator();
            if ui.button("Write bytes").clicked() {
                let dir = std::env::var("TRIAL_OUT").unwrap_or_else(|_| "/tmp".into());
                let path = format!("{dir}/egui-edited.bin");
                self.status = match std::fs::write(&path, &self.bytes) {
                    Ok(()) => format!("wrote {path}"),
                    Err(e) => e.to_string(),
                };
            }
            let same = self.bytes == samples::REQUESTS[self.sample].bytes;
            ui.label(format!(
                "{} bytes · cursor {} · selection {}..{} · {} · {}",
                self.bytes.len(),
                self.sel.end,
                self.sel.start,
                self.sel.end,
                if same {
                    "identical to sample"
                } else {
                    "modified"
                },
                self.status
            ));
        });
        let full = ui.available_size();
        let top_h = full.y * 0.55;
        ui.horizontal_top(|ui| {
            ui.set_height(top_h);
            ui.allocate_ui(Vec2::new(full.x * 0.5, top_h), |ui| self.text_pane(ui));
            ui.separator();
            ui.allocate_ui(Vec2::new(ui.available_width(), top_h), |ui| {
                self.hex_pane(ui)
            });
        });
        ui.separator();
        ui.label("Response diff: user A (left) vs user B (right)");
        self.diff_pane(ui);
    }

    fn text_pane(&mut self, ui: &mut egui::Ui) {
        let id = egui::Id::unique(EDITOR_ID);
        if self.push_cursor {
            let mut state = egui::text_edit::TextEditState::load(ui.ctx(), id).unwrap_or_default();
            state.cursor.set_char_range(Some(CCursorRange::two(
                CCursor::new(self.sel.start),
                CCursor::new(self.sel.end),
            )));
            state.store(ui.ctx(), id);
            self.push_cursor = false;
        }
        // Colour the byte markers; everything else is plain monospace.
        let mut layouter = |ui: &egui::Ui, buf: &dyn egui::TextBuffer, _wrap: f32| {
            let mut job = LayoutJob::default();
            let font = FontId::monospace(13.0);
            let plain = TextFormat::simple(font.clone(), ui.visuals().text_color());
            let marker = TextFormat::simple(font, MARKER);
            let mut start = 0;
            let s = buf.as_str();
            let mut last_marker = false;
            for (i, c) in s.char_indices() {
                let m = bytes::is_marker(c);
                if m != last_marker && i > start {
                    job.append(
                        &s[start..i],
                        0.0,
                        if last_marker {
                            marker.clone()
                        } else {
                            plain.clone()
                        },
                    );
                    start = i;
                }
                last_marker = m;
            }
            job.append(&s[start..], 0.0, if last_marker { marker } else { plain });
            ui.fonts_mut(|f| f.layout_job(job))
        };
        egui::ScrollArea::both()
            .id_salt("raw-scroll")
            .auto_shrink(false)
            .show(ui, |ui| {
                let out = egui::TextEdit::multiline(&mut self.text)
                    .id(id)
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .desired_rows(24)
                    .layouter(&mut layouter)
                    .show(ui);
                // Mark every line end (LF) so bare LF and CRLF are both visible.
                let painter = ui.painter();
                // TextEdit draws its selection only while focused: mirror the hex
                // selection ourselves when the hex view has focus.
                if !out.response.has_focus() {
                    let fill = ui.visuals().selection.bg_fill.gamma_multiply(0.6);
                    let end = self.sel.end.max(self.sel.start + 1);
                    for i in self.sel.start..end {
                        let a = out.galley.pos_from_cursor(CCursor::new(i));
                        let b = out.galley.pos_from_cursor(CCursor::new(i + 1));
                        let w = if (b.min.y - a.min.y).abs() < 1.0 {
                            (b.min.x - a.min.x).max(2.0)
                        } else {
                            6.0
                        };
                        let r = Rect::from_min_size(a.min, Vec2::new(w, a.height()))
                            .translate(out.galley_pos.to_vec2());
                        painter.rect_filled(r, 0.0, fill);
                    }
                }
                for row in &out.galley.rows {
                    if row.ends_with_newline {
                        let p = out.galley_pos + row.rect().right_center().to_vec2();
                        painter.text(
                            p + Vec2::new(2.0, 0.0),
                            Align2::LEFT_CENTER,
                            "↵",
                            FontId::monospace(11.0),
                            MARKER.gamma_multiply(0.6),
                        );
                    }
                }
                if out.response.changed() {
                    let cursor = out.cursor_range.map_or(0, |r| r.primary.index.0);
                    let b = bytes::decode(&self.text);
                    let canonical = bytes::encode(&b);
                    if canonical != self.text {
                        // A pasted or typed character became one or more bytes.
                        let at = bytes::byte_offset(&self.text, cursor);
                        self.sel = at..at;
                        self.push_cursor = true;
                        ui.ctx().request_repaint();
                    }
                    self.text = canonical;
                    self.bytes = b;
                } else if let Some(r) = out.cursor_range
                    && !self.push_cursor
                {
                    let [a, b] = r.sorted_cursors();
                    self.sel = a.index.0..b.index.0;
                }
            });
    }

    fn hex_pane(&mut self, ui: &mut egui::Ui) {
        let font = FontId::monospace(13.0);
        let cw = ui.fonts_mut(|f| f.glyph_width(&font, '0'));
        let line_h = 18.0;
        let rows = self.bytes.len().div_ceil(16).max(1);
        egui::ScrollArea::vertical()
            .id_salt("hex-scroll")
            .auto_shrink(false)
            .show_rows(ui, line_h, rows, |ui, range| {
                let width = cw * 78.0;
                let (rect, resp) = ui.allocate_exact_size(
                    Vec2::new(width, line_h * range.len() as f32),
                    Sense::click_and_drag(),
                );
                if resp.clicked() || resp.drag_started() {
                    resp.request_focus();
                }
                // Byte under the pointer: hex column or ASCII column.
                let hit = |pos: egui::Pos2| {
                    let row = range.start + ((pos.y - rect.top()) / line_h) as usize;
                    let col = (pos.x - rect.left()) / cw;
                    let i = if col >= 60.0 {
                        ((col - 60.0) as usize).min(15)
                    } else {
                        ((col - 10.0).max(0.0) / 3.0) as usize
                    };
                    (row * 16 + i.min(15)).min(self.bytes.len().saturating_sub(1))
                };
                if let Some(pos) = resp.interact_pointer_pos() {
                    let i = hit(pos);
                    if resp.drag_started() || resp.clicked() {
                        // Drags are reported after a threshold: anchor where the press began.
                        self.hex_anchor = ui.input(|inp| inp.pointer.press_origin()).map_or(i, hit);
                        self.low_nibble = false;
                    }
                    let a = self.hex_anchor;
                    let sel = if resp.dragged() || resp.drag_stopped() {
                        a.min(i)..a.max(i) + 1
                    } else {
                        i..i
                    };
                    if sel != self.sel {
                        self.sel = sel;
                        self.push_cursor = true;
                    }
                }
                if resp.has_focus() {
                    ui.memory_mut(|m| {
                        m.set_focus_lock_filter(
                            resp.id,
                            egui::EventFilter {
                                horizontal_arrows: true,
                                vertical_arrows: true,
                                ..Default::default()
                            },
                        )
                    });
                    self.hex_keys(ui);
                }
                let painter = ui.painter_at(rect);
                let text_color = ui.visuals().text_color();
                let weak = ui.visuals().weak_text_color();
                let sel_bg = ui.visuals().selection.bg_fill;
                for (k, row) in range.clone().enumerate() {
                    let y = rect.top() + k as f32 * line_h;
                    painter.text(
                        egui::pos2(rect.left(), y),
                        Align2::LEFT_TOP,
                        format!("{:08x}", row * 16),
                        font.clone(),
                        weak,
                    );
                    for j in 0..16 {
                        let i = row * 16 + j;
                        let Some(&b) = self.bytes.get(i) else { break };
                        let hx = rect.left() + cw * (10.0 + 3.0 * j as f32);
                        let ax = rect.left() + cw * (60.0 + j as f32);
                        let in_sel =
                            self.sel.contains(&i) || (self.sel.is_empty() && self.sel.start == i);
                        if in_sel {
                            let w = if self.sel.is_empty() { 1.0 } else { 2.0 };
                            painter.rect_filled(
                                Rect::from_min_size(egui::pos2(hx, y), Vec2::new(cw * w, line_h)),
                                0.0,
                                sel_bg,
                            );
                            painter.rect_filled(
                                Rect::from_min_size(egui::pos2(ax, y), Vec2::new(cw, line_h)),
                                0.0,
                                sel_bg,
                            );
                        }
                        let c = bytes::byte_to_char(b);
                        let special = bytes::is_marker(c) || b == b'\n';
                        painter.text(
                            egui::pos2(hx, y),
                            Align2::LEFT_TOP,
                            format!("{b:02x}"),
                            font.clone(),
                            if special { MARKER } else { text_color },
                        );
                        let shown = if (0x20..0x7f).contains(&b) { c } else { '.' };
                        painter.text(
                            egui::pos2(ax, y),
                            Align2::LEFT_TOP,
                            shown,
                            font.clone(),
                            if special { MARKER } else { text_color },
                        );
                    }
                }
                if resp.has_focus() {
                    painter.rect_stroke(
                        rect,
                        0.0,
                        Stroke::new(1.0, sel_bg),
                        egui::StrokeKind::Inside,
                    );
                }
            });
    }

    /// Hex digits overwrite the byte at the cursor, high nibble first.
    fn hex_keys(&mut self, ui: &egui::Ui) {
        let events = ui.input(|i| i.events.clone());
        let last = self.bytes.len().saturating_sub(1);
        for e in events {
            match e {
                egui::Event::Text(t) => {
                    for d in t.chars().filter_map(bytes::hex_digit) {
                        let i = self.sel.start.min(last);
                        let Some(b) = self.bytes.get_mut(i) else {
                            return;
                        };
                        *b = if self.low_nibble {
                            (*b & 0xf0) | d
                        } else {
                            (d << 4) | (*b & 0x0f)
                        };
                        if self.low_nibble {
                            self.sel = (i + 1).min(last)..(i + 1).min(last);
                        } else {
                            self.sel = i..i;
                        }
                        self.low_nibble = !self.low_nibble;
                        self.text = bytes::encode(&self.bytes);
                        self.push_cursor = true;
                    }
                }
                egui::Event::Key {
                    key, pressed: true, ..
                } => {
                    let i = self.sel.start as i64;
                    let to = match key {
                        Key::ArrowLeft => i - 1,
                        Key::ArrowRight => i + 1,
                        Key::ArrowUp => i - 16,
                        Key::ArrowDown => i + 16,
                        _ => continue,
                    };
                    let to = to.clamp(0, last as i64) as usize;
                    self.sel = to..to;
                    self.low_nibble = false;
                    self.push_cursor = true;
                }
                _ => {}
            }
        }
    }

    fn diff_pane(&mut self, ui: &mut egui::Ui) {
        let font = FontId::monospace(12.5);
        let half = (ui.available_width() - 16.0) / 2.0;
        let visuals = ui.visuals().clone();
        let line = |text: &str, hl: &Option<Range<usize>>, bg: Color32| {
            let mut job = LayoutJob::default();
            let base = TextFormat {
                font_id: font.clone(),
                color: visuals.text_color(),
                background: bg,
                ..Default::default()
            };
            let strong = TextFormat {
                background: Color32::from_rgba_unmultiplied(255, 200, 0, 90),
                ..base.clone()
            };
            let chars: Vec<char> = text.chars().collect();
            let r = hl.clone().unwrap_or(0..0);
            for (part, fmt) in [
                (0..r.start, &base),
                (r.clone(), &strong),
                (r.end..chars.len(), &base),
            ] {
                let s: String = chars[part].iter().collect();
                job.append(&s, 0.0, fmt.clone());
            }
            job
        };
        egui::ScrollArea::vertical()
            .id_salt("diff")
            .auto_shrink(false)
            .show_rows(ui, ROW_H, self.diff.len(), |ui, range| {
                for row in &self.diff[range] {
                    let (lbg, rbg) = match row.kind {
                        Kind::Same => (Color32::TRANSPARENT, Color32::TRANSPARENT),
                        Kind::Changed => (
                            Color32::from_rgba_unmultiplied(200, 60, 60, 50),
                            Color32::from_rgba_unmultiplied(60, 180, 80, 50),
                        ),
                        Kind::Removed => (
                            Color32::from_rgba_unmultiplied(200, 60, 60, 70),
                            Color32::TRANSPARENT,
                        ),
                        Kind::Added => (
                            Color32::TRANSPARENT,
                            Color32::from_rgba_unmultiplied(60, 180, 80, 70),
                        ),
                    };
                    ui.horizontal(|ui| {
                        for (text, hl, bg) in [
                            (&row.left, &row.left_hl, lbg),
                            (&row.right, &row.right_hl, rbg),
                        ] {
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::new(half, ROW_H), Sense::hover());
                            ui.painter().rect_filled(rect, 0.0, bg);
                            if let Some(t) = text {
                                let galley = ui
                                    .fonts_mut(|f| f.layout_job(line(t, hl, Color32::TRANSPARENT)));
                                ui.painter().with_clip_rect(rect).galley(
                                    rect.left_center() - Vec2::new(-4.0, galley.size().y / 2.0),
                                    galley,
                                    visuals.text_color(),
                                );
                            }
                        }
                    });
                }
            });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        let t0 = Instant::now();
        if (self.bench.is_some() || self.typing.is_some())
            && let Some(cpu) = frame.info().cpu_usage
        {
            self.frame_cpu.push(cpu as f64 * 1000.0);
        }
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.view, View::History, "History");
                ui.selectable_value(&mut self.view, View::Editor, "Raw editor · hex · diff");
            });
        });
        egui::CentralPanel::default().show(ui, |ui| match self.view {
            View::History => self.history(ui),
            View::Editor => self.editor(ui),
        });
        if self.bench.is_some() || self.typing.is_some() {
            self.ui_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
    }
}
