//! The exact-bytes editor: a text pane (one character per byte, CR, TAB
//! and non-printables as markers, LF marked at each line end) and a hex
//! pane, with one selection shared by both. Read-only for flow views,
//! editable for intercept and replay. Adapted from the egui prototype
//! (`prototypes/egui-trial`).

use std::ops::Range;

use egui::text::{CCursor, CCursorRange, CharIndex, LayoutJob};
use egui::{Align2, Color32, FontId, Key, Rect, Sense, Stroke, TextFormat, Vec2};

use crate::bytes::{self, ByteBuffer};

pub const MARKER: Color32 = Color32::from_rgb(255, 150, 60);
/// Fuzzer insertion-point markers (`§`).
pub const SIGN: Color32 = Color32::from_rgb(90, 200, 120);

/// How a run of the editor's text is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Run {
    Plain = 0,
    /// A byte shown as a symbol (control character, DEL, byte >= 0x80).
    Marker = 1,
    /// The first byte of a `§` pair, drawn as `§`.
    Sign = 2,
    /// The second byte of a `§` pair, drawn as nothing.
    Hidden = 3,
}

/// Split the editor's canonical text (one character per byte) into runs to
/// draw. With `section_signs`, each C2 A7 pair (UTF-8 `§`) becomes a `§`
/// and a hidden character, so the drawn text keeps one character per byte
/// and the cursor positions stay right.
fn display_runs(text: &str, section_signs: bool) -> Vec<(Run, String)> {
    const C2: char = '\u{28C2}';
    const A7: char = '\u{28A7}';
    let chars: Vec<char> = text.chars().collect();
    let mut runs: Vec<(Run, String)> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let pieces: &[(Run, char)] = if section_signs && c == C2 && chars.get(i + 1) == Some(&A7) {
            i += 1;
            &[(Run::Sign, '§'), (Run::Hidden, A7)]
        } else if bytes::is_marker(c) {
            &[(Run::Marker, c)]
        } else {
            &[(Run::Plain, c)]
        };
        for &(kind, ch) in pieces {
            match runs.last_mut() {
                Some((k, s)) if *k == kind => s.push(ch),
                _ => runs.push((kind, ch.to_string())),
            }
        }
        i += 1;
    }
    runs
}
const HEX_LINE_H_PT: f32 = 18.0;

/// The row height at the zoom of the pane being drawn.
fn hex_line_h() -> f32 {
    crate::panes::z(HEX_LINE_H_PT)
}
/// Text font size; also used by the hex pane.
const FONT: f32 = 13.0;

/// Which panes a [`ByteEditor`] shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Panes {
    /// Text and hex side by side (editors).
    #[default]
    Both,
    /// The text pane alone.
    Text,
    /// The hex pane alone.
    Hex,
}

pub struct ByteEditor {
    pub buf: ByteBuffer,
    /// The panes shown; the bytes and the selection are the same in all.
    pub panes: Panes,
    original: Vec<u8>,
    salt: &'static str,
    read_only: bool,
    /// Selection in bytes (an empty range is the cursor).
    sel: Range<usize>,
    /// Push `sel` into the text widget on the next frame.
    push_cursor: bool,
    low_nibble: bool,
    hex_anchor: usize,
    /// Enter types CR LF (raw HTTP/1 heads want CRLF).
    pub enter_crlf: bool,
    pub wrap: bool,
    /// Draw each `§` (the UTF-8 bytes C2 A7, the fuzzer's insertion-point
    /// marker) as one highlighted `§` instead of its two byte symbols. Only
    /// the drawing changes: the bytes, the cursor (still one step per byte)
    /// and the hex pane stay exact.
    pub section_signs: bool,
    /// Show a "→ Decoder" button (see [`ByteEditor::take_to_decoder`]).
    pub decoder_button: bool,
    /// The selection (or everything) and its range, when that button was
    /// pressed.
    to_decoder: Option<(Vec<u8>, Range<usize>)>,
}

impl ByteEditor {
    pub fn new(salt: &'static str, read_only: bool) -> Self {
        ByteEditor {
            buf: ByteBuffer::default(),
            panes: Panes::Both,
            original: Vec::new(),
            salt,
            read_only,
            sel: 0..0,
            push_cursor: true,
            low_nibble: false,
            hex_anchor: 0,
            enter_crlf: true,
            wrap: true,
            section_signs: false,
            decoder_button: false,
            to_decoder: None,
        }
    }

    /// Offer "→ Decoder" in the toolbar.
    pub fn with_decoder_button(mut self) -> Self {
        self.decoder_button = true;
        self
    }

    /// The bytes sent to the Decoder since the last call, with their range.
    pub fn take_to_decoder(&mut self) -> Option<(Vec<u8>, Range<usize>)> {
        self.to_decoder.take()
    }

    /// Put `with` in place of `range` and select it. Returns false when
    /// read-only or the range is outside the bytes.
    pub fn replace(&mut self, range: Range<usize>, with: &[u8]) -> bool {
        if self.read_only || range.start > range.end || range.end > self.buf.len() {
            return false;
        }
        self.buf.splice(range.clone(), with);
        self.sel = range.start..range.start + with.len();
        self.push_cursor = true;
        true
    }

    /// Draw `§` markers as one symbol (see [`ByteEditor::section_signs`]).
    pub fn with_section_signs(mut self) -> Self {
        self.section_signs = true;
        self
    }

    /// Load new bytes; they become the "unmodified" reference.
    pub fn set(&mut self, b: Vec<u8>) {
        self.original = b.clone();
        self.buf = ByteBuffer::new(b);
        self.sel = 0..0;
        self.push_cursor = true;
        self.low_nibble = false;
    }

    /// The current bytes become the "unmodified" reference (after a save).
    pub fn mark_saved(&mut self) {
        self.original = self.buf.bytes().to_vec();
    }

    pub fn revert(&mut self) {
        let o = self.original.clone();
        self.set(o);
    }

    pub fn bytes(&self) -> &[u8] {
        self.buf.bytes()
    }

    pub fn is_modified(&self) -> bool {
        self.buf.bytes() != self.original.as_slice()
    }

    pub fn selection(&self) -> Range<usize> {
        self.sel.clone()
    }

    /// Put `start` before and `end` after the selection (or at the cursor),
    /// then select what they enclose. Returns false when read-only.
    pub fn wrap_selection(&mut self, start: &[u8], end: &[u8]) -> bool {
        if self.read_only {
            return false;
        }
        let n = self.buf.len();
        let (a, b) = (self.sel.start.min(n), self.sel.end.min(n));
        self.buf.splice(b..b, end);
        self.buf.splice(a..a, start);
        self.sel = a + start.len()..b + start.len();
        self.push_cursor = true;
        true
    }

    /// Remove every occurrence of `marker`; the cursor goes to the start.
    pub fn remove_all(&mut self, marker: &[u8]) -> usize {
        if self.read_only || marker.is_empty() {
            return 0;
        }
        let (out, removed) = remove_all(self.buf.bytes(), marker);
        if removed > 0 {
            self.buf = ByteBuffer::new(out);
            self.sel = 0..0;
            self.push_cursor = true;
        }
        removed
    }

    /// The toolbar line, then the text and hex panes side by side, filling
    /// the available space. Returns true when the bytes changed.
    /// The editor's id salt (the hex view and per-flow ids key off it).
    pub fn salt(&self) -> &'static str {
        self.salt
    }

    pub fn show(&mut self, ui: &mut egui::Ui) -> bool {
        let before = self.buf.len();
        let mut changed = false;
        ui.horizontal(|ui| {
            let n = self.buf.len();
            let body = bytes::body_len(self.buf.bytes())
                .map(|b| format!(" · body {b}"))
                .unwrap_or_default();
            ui.label(
                egui::RichText::new(format!(
                    "{n} bytes{body} · cursor {} (0x{:x}) · selection {}",
                    self.sel.start,
                    self.sel.start,
                    if self.sel.is_empty() {
                        "none".to_string()
                    } else {
                        format!("{}..{} ({} bytes)", self.sel.start, self.sel.end, self.sel.len())
                    }
                ))
                .small(),
            );
            if !self.read_only && self.is_modified() {
                ui.label(egui::RichText::new("modified").small().color(MARKER));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.panes != Panes::Hex {
                    ui.checkbox(&mut self.wrap, "Wrap");
                }
                if !self.read_only {
                    ui.checkbox(&mut self.enter_crlf, "Enter = CR LF")
                        .on_hover_text("Enter types CR LF instead of a bare LF. Existing bytes are never changed.");
                    if ui
                        .add_enabled(self.is_modified(), egui::Button::new("Revert"))
                        .clicked()
                    {
                        self.revert();
                        changed = true;
                    }
                }
                if self.decoder_button
                    && ui
                        .button("→ Decoder")
                        .on_hover_text("Send the selection (or everything) to the Decoder")
                        .clicked()
                {
                    let range = if self.sel.is_empty() {
                        0..self.buf.len()
                    } else {
                        self.sel.start.min(self.buf.len())..self.sel.end.min(self.buf.len())
                    };
                    self.to_decoder = Some((self.selected_bytes().to_vec(), range));
                }
                if ui
                    .button("Copy hex")
                    .on_hover_text("Copy the selection (or everything) as hex")
                    .clicked()
                {
                    ui.ctx().copy_text(hex_string(self.selected_bytes()));
                }
                if ui
                    .button("Copy text")
                    .on_hover_text("Copy the selection (or everything) as UTF-8 text, invalid bytes replaced")
                    .clicked()
                {
                    ui.ctx().copy_text(bytes::lossy(self.selected_bytes()));
                }
            });
        });
        let full = ui.available_size();
        let cw = ui.fonts_mut(|f| f.glyph_width(&crate::fonts::editor(FONT), '0'));
        match self.panes {
            Panes::Text => {
                changed |= self.text_pane(ui);
                return changed || before != self.buf.len();
            }
            Panes::Hex => {
                changed |= self.hex_pane(ui, cw);
                return changed || before != self.buf.len();
            }
            Panes::Both => {}
        }
        // The hex pane gets its natural width when it can; it scrolls sideways
        // when the text pane would get less than 40% of the space.
        let hex_w = (cw * 77.0 + 16.0).min(full.x * 0.6);
        ui.horizontal_top(|ui| {
            ui.set_height(full.y);
            ui.allocate_ui(Vec2::new(full.x - hex_w - 12.0, full.y), |ui| {
                changed |= self.text_pane(ui);
            });
            ui.separator();
            ui.allocate_ui(Vec2::new(ui.available_width(), full.y), |ui| {
                changed |= self.hex_pane(ui, cw);
            });
        });
        changed || before != self.buf.len()
    }

    fn selected_bytes(&self) -> &[u8] {
        let b = self.buf.bytes();
        if self.sel.is_empty() {
            b
        } else {
            &b[self.sel.start.min(b.len())..self.sel.end.min(b.len())]
        }
    }

    fn text_pane(&mut self, ui: &mut egui::Ui) -> bool {
        let id = ui.make_persistent_id(("raw-text", self.salt));
        if self.push_cursor {
            let mut state = egui::text_edit::TextEditState::load(ui.ctx(), id).unwrap_or_default();
            state.cursor.set_char_range(Some(CCursorRange::two(
                CCursor::new(self.sel.start),
                CCursor::new(self.sel.end),
            )));
            state.store(ui.ctx(), id);
            self.push_cursor = false;
        }
        let wrap = self.wrap;
        let section_signs = self.section_signs;
        // Colour the byte markers; everything else is plain monospace.
        let mut layouter = |ui: &egui::Ui, buf: &dyn egui::TextBuffer, wrap_width: f32| {
            let mut job = LayoutJob::default();
            if wrap {
                job.wrap.max_width = wrap_width;
            }
            let font = crate::fonts::editor(FONT);
            let formats = [
                TextFormat::simple(font.clone(), ui.visuals().text_color()),
                TextFormat::simple(font.clone(), MARKER),
                TextFormat {
                    background: SIGN.gamma_multiply(0.25),
                    ..TextFormat::simple(font, SIGN)
                },
                // The second byte of a `§`: nearly no width, not visible.
                TextFormat::simple(FontId::monospace(1.0), Color32::TRANSPARENT),
            ];
            for (kind, run) in display_runs(buf.as_str(), section_signs) {
                job.append(&run, 0.0, formats[kind as usize].clone());
            }
            ui.fonts_mut(|f| f.layout_job(job))
        };
        let mut changed = false;
        let read_only = self.read_only;
        egui::ScrollArea::both()
            .id_salt(("raw-scroll", self.salt))
            .auto_shrink(false)
            .show(ui, |ui| {
                if !read_only && self.exact_paste(ui, id) {
                    changed = true;
                }
                let mut edit_text = self.buf.text().to_string();
                let mut view_text: &str = self.buf.text();
                let widget = if read_only {
                    egui::TextEdit::multiline(&mut view_text)
                } else {
                    egui::TextEdit::multiline(&mut edit_text)
                };
                let out = widget
                    .id(id)
                    .code_editor()
                    .desired_width(if wrap {
                        ui.available_width()
                    } else {
                        f32::INFINITY
                    })
                    .desired_rows(12)
                    .min_size(ui.available_size())
                    .layouter(&mut layouter)
                    .show(ui);
                let painter = ui.painter();
                // TextEdit draws its selection only while focused: paint the
                // shared selection ourselves otherwise (from the hex pane).
                if !out.response.has_focus() && !self.sel.is_empty() {
                    let fill = ui.visuals().selection.bg_fill.gamma_multiply(0.6);
                    let mut row_start = 0usize;
                    for row in &out.galley.rows {
                        let n = row.char_count_including_newline().0;
                        let (a, b) = (
                            self.sel.start.max(row_start),
                            self.sel.end.min(row_start + n),
                        );
                        if a < b {
                            let x0 = row.x_offset(CharIndex(a - row_start));
                            let x1 = if b - row_start > row.glyphs.len() {
                                row.size.x + 6.0
                            } else {
                                row.x_offset(CharIndex(b - row_start))
                            };
                            let r = Rect::from_min_max(
                                egui::pos2(row.pos.x + x0, row.min_y()),
                                egui::pos2(row.pos.x + x1.max(x0 + 2.0), row.max_y()),
                            )
                            .translate(out.galley_pos.to_vec2());
                            painter.rect_filled(r, 0.0, fill);
                        }
                        row_start += n;
                        if row_start >= self.sel.end {
                            break;
                        }
                    }
                }
                // Mark every LF so bare LF and CRLF are both visible.
                let lf = MARKER.gamma_multiply(0.6);
                for row in &out.galley.rows {
                    if row.ends_with_newline {
                        let p = out.galley_pos + row.rect().right_center().to_vec2();
                        painter.text(
                            p + Vec2::new(2.0, 0.0),
                            Align2::LEFT_CENTER,
                            "↵",
                            crate::fonts::editor(11.0),
                            lf,
                        );
                    }
                }
                if !read_only && out.response.changed() {
                    let cursor = out.cursor_range.map_or(0, |r| r.primary.index.0);
                    let at = self.buf.apply_edit(&edit_text, cursor, self.enter_crlf);
                    if self.buf.text() != edit_text {
                        // A typed character became other bytes, or Enter
                        // became CR LF: put the cursor after them.
                        self.sel = at..at;
                        self.push_cursor = true;
                        ui.ctx().request_repaint();
                    } else {
                        self.sel = at..at;
                    }
                    changed = true;
                } else if let Some(r) = out.cursor_range
                    && !self.push_cursor
                    && out.response.has_focus()
                {
                    let [a, b] = r.sorted_cursors();
                    self.sel = a.index.0..b.index.0;
                }
            });
        changed
    }

    /// Paste with the clipboard's exact text. egui-winit turns CRLF into LF
    /// before the text widget sees a paste, which breaks raw HTTP/1 heads, so
    /// a paste into the focused text pane is taken over: the clipboard is read
    /// directly and spliced into the bytes over the selection. If the
    /// clipboard can't be read this way, egui's own paste goes ahead.
    fn exact_paste(&mut self, ui: &egui::Ui, id: egui::Id) -> bool {
        if !ui.memory(|m| m.has_focus(id)) {
            return false;
        }
        let pasting = ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Paste(_))));
        if !pasting {
            return false;
        }
        let Some(text) = arboard::Clipboard::new()
            .and_then(|mut c| c.get_text())
            .ok()
        else {
            return false;
        };
        ui.input_mut(|i| i.events.retain(|e| !matches!(e, egui::Event::Paste(_))));
        let at = self.buf.paste(self.sel.clone(), &text);
        self.sel = at..at;
        self.push_cursor = true;
        ui.ctx().request_repaint();
        true
    }

    fn hex_pane(&mut self, ui: &mut egui::Ui, cw: f32) -> bool {
        let font = crate::fonts::editor(FONT);
        let rows = self.buf.len().div_ceil(16).max(1);
        let mut changed = false;
        // The rows are one block with no gaps: `show_rows` must not count item spacing.
        let spacing = ui.spacing().item_spacing.y;
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::both()
            .id_salt(("hex-scroll", self.salt))
            .auto_shrink(false)
            .show_rows(ui, hex_line_h(), rows, |ui, range| {
                let width = cw * 77.0;
                let (rect, resp) = ui.allocate_exact_size(
                    Vec2::new(width, hex_line_h() * range.len() as f32),
                    Sense::click_and_drag(),
                );
                if resp.clicked() || resp.drag_started() {
                    resp.request_focus();
                }
                let len = self.buf.len();
                // Byte under the pointer: hex column or ASCII column.
                let hit = |pos: egui::Pos2| {
                    let row = range.start + ((pos.y - rect.top()) / hex_line_h()).max(0.0) as usize;
                    let col = (pos.x - rect.left()) / cw;
                    let i = if col >= 60.0 {
                        ((col - 60.0) as usize).min(15)
                    } else {
                        ((col - 10.0).max(0.0) / 3.0) as usize
                    };
                    (row * 16 + i.min(15)).min(len.saturating_sub(1))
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
                    changed |= self.hex_keys(ui);
                }
                let painter = ui.painter_at(rect);
                let text_color = ui.visuals().text_color();
                let weak = ui.visuals().weak_text_color();
                let sel_bg = ui.visuals().selection.bg_fill;
                let data = self.buf.bytes();
                for (k, row) in range.clone().enumerate() {
                    let y = rect.top() + k as f32 * hex_line_h();
                    painter.text(
                        egui::pos2(rect.left(), y),
                        Align2::LEFT_TOP,
                        format!("{:08x}", row * 16),
                        font.clone(),
                        weak,
                    );
                    for j in 0..16 {
                        let i = row * 16 + j;
                        let Some(&b) = data.get(i) else { break };
                        let hx = rect.left() + cw * (10.0 + 3.0 * j as f32);
                        let ax = rect.left() + cw * (60.0 + j as f32);
                        let in_sel =
                            self.sel.contains(&i) || (self.sel.is_empty() && self.sel.start == i);
                        if in_sel {
                            let w = if self.sel.is_empty() { 1.0 } else { 2.0 };
                            let hx = if self.sel.is_empty() && self.low_nibble {
                                hx + cw
                            } else {
                                hx
                            };
                            painter.rect_filled(
                                Rect::from_min_size(
                                    egui::pos2(hx, y),
                                    Vec2::new(cw * w, hex_line_h()),
                                ),
                                0.0,
                                sel_bg,
                            );
                            painter.rect_filled(
                                Rect::from_min_size(egui::pos2(ax, y), Vec2::new(cw, hex_line_h())),
                                0.0,
                                sel_bg,
                            );
                        }
                        let c = bytes::byte_to_char(b);
                        let special = bytes::is_marker(c) || b == b'\n';
                        let color = if special { MARKER } else { text_color };
                        painter.text(
                            egui::pos2(hx, y),
                            Align2::LEFT_TOP,
                            format!("{b:02x}"),
                            font.clone(),
                            color,
                        );
                        let shown = if (0x20..0x7f).contains(&b) { c } else { '.' };
                        painter.text(
                            egui::pos2(ax, y),
                            Align2::LEFT_TOP,
                            shown,
                            font.clone(),
                            color,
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
        ui.spacing_mut().item_spacing.y = spacing;
        changed
    }

    /// Hex digits overwrite the byte at the cursor, high nibble first;
    /// arrows move. Only while the hex pane has focus.
    fn hex_keys(&mut self, ui: &egui::Ui) -> bool {
        let events = ui.input(|i| i.events.clone());
        let last = self.buf.len().saturating_sub(1);
        let mut changed = false;
        for e in events {
            match e {
                egui::Event::Copy => ui.ctx().copy_text(hex_string(self.selected_bytes())),
                egui::Event::Text(t) if !self.read_only => {
                    for d in t.chars().filter_map(bytes::hex_digit) {
                        let i = self.sel.start.min(last);
                        if i >= self.buf.len() {
                            return changed;
                        }
                        self.buf.set_nibble(i, !self.low_nibble, d);
                        changed = true;
                        let next = if self.low_nibble {
                            (i + 1).min(last)
                        } else {
                            i
                        };
                        self.sel = next..next;
                        self.low_nibble = !self.low_nibble;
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
        changed
    }
}

/// `b` without any `marker`, and how many were removed.
pub fn remove_all(b: &[u8], marker: &[u8]) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(b.len());
    let (mut i, mut n) = (0, 0);
    while i < b.len() {
        if !marker.is_empty() && b[i..].starts_with(marker) {
            i += marker.len();
            n += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    (out, n)
}

pub fn hex_string(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 3);
    for (i, x) in b.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{x:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn section_signs_keep_one_character_per_byte() {
        let text = bytes::encode("a=\u{a7}x\u{a7}&\r\n".as_bytes());
        let runs = display_runs(&text, true);
        let drawn: String = runs.iter().map(|(_, s)| s.as_str()).collect();
        assert_eq!(drawn.chars().count(), text.chars().count());
        let kinds: Vec<Run> = runs.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            kinds,
            [
                Run::Plain,
                Run::Sign,
                Run::Hidden,
                Run::Plain,
                Run::Sign,
                Run::Hidden,
                Run::Plain,
                Run::Marker,
                Run::Plain
            ]
        );
        // Off: every byte keeps its own symbol.
        assert!(
            display_runs(&text, false)
                .iter()
                .all(|(k, _)| *k != Run::Sign)
        );
        // A lone C2 is not a marker pair.
        let lone = bytes::encode(&[0xc2, b'x']);
        assert!(
            display_runs(&lone, true)
                .iter()
                .all(|(k, _)| *k != Run::Sign)
        );
    }

    #[test]
    fn editor_tracks_modification() {
        let mut e = ByteEditor::new("t", false);
        e.set(b"GET / HTTP/1.1\r\n\r\n".to_vec());
        assert!(!e.is_modified());
        e.buf.splice(0..3, b"PUT");
        assert!(e.is_modified());
        e.revert();
        assert_eq!(e.bytes(), b"GET / HTTP/1.1\r\n\r\n");
        e.buf.set_nibble(0, true, 0);
        e.mark_saved();
        assert!(!e.is_modified());
        assert_eq!(hex_string(b"\r\n\x00"), "0d 0a 00");
    }
}
