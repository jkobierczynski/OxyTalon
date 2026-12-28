//! The exact-bytes editor: a text pane (one character per byte, CR, TAB
//! and non-printables as markers, LF marked at each line end) and a hex
//! pane, with one selection shared by both. Read-only for flow views,
//! editable for intercept and replay. Adapted from the egui prototype
//! (`prototypes/egui-trial`).

use std::ops::Range;

use egui::text::{CCursor, CCursorRange, CharIndex, LayoutJob};
use egui::{Align2, Color32, FontId, Key, Rect, Sense, Stroke, TextFormat, Vec2};

use crate::bytes::{self, ByteBuffer};
use crate::find::{self, Search};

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
/// Cut a plain run that starts at byte `at` of the text into pieces by the
/// syntax spans (byte ranges of the text, in order); `next` is the first span
/// that may still reach this run or a later one.
fn split_run<'a>(
    run: &'a str,
    at: usize,
    spans: &[(std::ops::Range<usize>, crate::syntax::Tok)],
    next: &mut usize,
) -> Vec<(&'a str, Option<crate::syntax::Tok>)> {
    let end = at + run.len();
    let mut out = Vec::new();
    let mut pos = at;
    while *next < spans.len() && spans[*next].0.end <= at {
        *next += 1;
    }
    let mut k = *next;
    while k < spans.len() && spans[k].0.start < end {
        let (r, t) = (&spans[k].0, spans[k].1);
        let (a, b) = (r.start.max(pos), r.end.min(end));
        if a > pos {
            out.push((&run[pos - at..a - at], None));
        }
        if b > a {
            out.push((&run[a - at..b - at], Some(t)));
            pos = b;
        }
        if r.end > end {
            break;
        }
        k += 1;
    }
    *next = k;
    if pos < end {
        out.push((&run[pos - at..], None));
    }
    out
}

const HEX_LINE_H_PT: f32 = 18.0;

/// The row height at the zoom of the pane being drawn.
fn hex_line_h() -> f32 {
    crate::panes::z(HEX_LINE_H_PT)
}
/// Text font size; also used by the hex pane.
const FONT: f32 = 13.0;
/// The line numbers are smaller than the text and fainter: the share of the
/// text colour they get, the rest being the background.
const NUMBER_FONT: f32 = 10.0;
const NUMBER_SHARE: f32 = 0.55;

/// Matches of a search in the editor's bytes.
const HIT: Color32 = Color32::from_rgba_premultiplied(110, 92, 0, 110);
/// The current match's outline.
const HIT_CURRENT: Color32 = Color32::from_rgb(255, 190, 40);

/// The editor's Find bar: a search, its hits in the bytes and the one
/// selected. Hits are byte ranges, which are also character ranges of the
/// text pane (one character per byte).
#[derive(Default)]
pub struct FindBar {
    pub open: bool,
    pub search: Search,
    hits: Vec<Range<usize>>,
    current: Option<usize>,
    error: Option<String>,
    /// The search and the editor generation the hits are for.
    computed: Option<(Search, u64)>,
    /// Go to the first hit once the hits are computed (new bytes or search).
    jump: bool,
    /// Bring the current hit into view on the next frame.
    scroll: bool,
    /// Focus the search field on the next frame.
    focus: bool,
}

impl FindBar {
    /// The number of hits and which one is current (from 0).
    pub fn status(&self) -> (usize, Option<usize>) {
        (self.hits.len(), self.current)
    }
}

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

/// A message-level action the right-click menu offers when the editor's
/// owner asks for it ([`ByteEditor::actions`]); the owner carries it out
/// after [`ByteEditor::take_action`]. The editor itself only knows bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageAction {
    Replay,
    Fuzzer,
    ActiveScan,
    Comparer,
    Organizer,
    Note,
    Finding,
    BrowserRequest,
    BrowserResponse,
    CopyUrl,
    CopyCurl,
}

impl MessageAction {
    pub fn label(self) -> &'static str {
        match self {
            MessageAction::Replay => "Send to Replay",
            MessageAction::Fuzzer => "Send to Intruder",
            MessageAction::ActiveScan => "Active scan…",
            MessageAction::Comparer => "Send to Comparer",
            MessageAction::Organizer => "Save to Organizer…",
            MessageAction::Note => "Add to note…",
            MessageAction::Finding => "Record finding…",
            MessageAction::BrowserRequest => "Open request in browser",
            MessageAction::BrowserResponse => "Open response in browser",
            MessageAction::CopyUrl => "Copy URL",
            MessageAction::CopyCurl => "Copy as curl command (bash)",
        }
    }

    /// Copy entries go with the other copy entries in the menu.
    fn is_copy(self) -> bool {
        matches!(self, MessageAction::CopyUrl | MessageAction::CopyCurl)
    }
}

/// A one-line menu label for a payload: its bytes as text, control bytes
/// shown as escapes, cut to a readable length.
fn payload_label(p: &[u8]) -> String {
    let mut s = String::new();
    for &b in p.iter().take(80) {
        match b {
            b'\t' => s.push_str("\\t"),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            0x20..=0x7e => s.push(b as char),
            _ => s.push('\u{fffd}'),
        }
    }
    if p.len() > 80 {
        s.push('…');
    }
    if s.is_empty() {
        "(empty)".to_string()
    } else {
        s
    }
}

/// A group of payloads the **Insert payload** menu offers: the built-in
/// starter library or an extension's payloads, loaded once from the daemon
/// ([`crate::client::Backend::payload_library`]) and shared by reference
/// with every editable editor. The editor only inserts bytes; the app
/// fetches them.
#[derive(Clone, Default, Debug)]
pub struct PayloadLibrary {
    pub groups: Vec<PayloadGroup>,
}

#[derive(Clone, Debug)]
pub struct PayloadGroup {
    pub id: String,
    pub title: String,
    /// The payloads, as bytes (shown truncated; inserted whole).
    pub items: Vec<Vec<u8>>,
}

/// The project's external tools, as the right-click menu shows them. Kept in
/// the context's memory (like the syntax colours) by `app/pipes.rs`.
#[derive(Clone, Default, Debug)]
pub struct PipeLibrary {
    /// A person allowed running them.
    pub allowed: bool,
    pub tools: Vec<PipeEntry>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PipeEntry {
    pub id: String,
    pub title: String,
    /// The command line, on hover.
    pub runs: String,
}

/// A tool picked in **Pipe through**, for the app to run.
#[derive(Clone, Debug)]
pub struct PipeAsk {
    pub tool: String,
    pub title: String,
    pub bytes: Vec<u8>,
    /// Where the bytes stand; the whole message when nothing was selected.
    pub range: Range<usize>,
    pub whole: bool,
}

fn pipes_key() -> egui::Id {
    egui::Id::unique("oxytalon-pipes")
}

fn pipes_open_key() -> egui::Id {
    egui::Id::unique("oxytalon-pipes-open")
}

pub fn set_pipes(ctx: &egui::Context, lib: std::sync::Arc<PipeLibrary>) {
    ctx.data_mut(|d| d.insert_temp(pipes_key(), lib));
}

/// Whether a **Pipe through** menu was drawn since the last call: the time
/// to look for tools another client changed.
pub fn take_pipes_open(ctx: &egui::Context) -> bool {
    ctx.data_mut(|d| std::mem::take(d.get_temp_mut_or_default::<bool>(pipes_open_key())))
}

fn line_numbers_key() -> egui::Id {
    egui::Id::unique("oxytalon-line-numbers")
}

/// Whether the text panes number their lines: one choice for every message
/// editor, which the app keeps in its settings.
pub fn line_numbers(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp(line_numbers_key()))
        .unwrap_or_default()
}

pub fn set_line_numbers(ctx: &egui::Context, on: bool) {
    ctx.data_mut(|d| d.insert_temp(line_numbers_key(), on));
}

/// The number of each real line in view and the height its middle is at. A
/// wrapped line has its number on its first row only.
fn numbered_rows(galley: &egui::Galley, top: f32, view: egui::Rangef) -> Vec<(f32, usize)> {
    let mut out = Vec::new();
    let mut line = 1;
    let mut starts = true;
    for row in &galley.rows {
        let (a, b) = (top + row.min_y(), top + row.max_y());
        if a > view.max {
            break;
        }
        if starts && b >= view.min {
            out.push(((a + b) / 2.0, line));
        }
        starts = row.ends_with_newline;
        line += usize::from(starts);
    }
    out
}

pub struct ByteEditor {
    pub buf: ByteBuffer,
    /// The side of an exchange this editor shows: its background takes
    /// that pane's theme colour (`theme::pane_color`). `None`: edit boxes'.
    pub pane: Option<crate::theme::MessagePane>,
    /// The panes shown; the bytes and the selection are the same in all.
    pub panes: Panes,
    original: Vec<u8>,
    salt: &'static str,
    read_only: bool,
    /// Selection in bytes (an empty range is the cursor).
    sel: Range<usize>,
    /// Push `sel` into the text widget on the next frame.
    push_cursor: bool,
    /// The text widget's own selection last frame: a change is the
    /// person selecting there. (A read-only text widget does not keep
    /// focus, so its selection is read whenever it changes.)
    text_range: Option<Range<usize>>,
    low_nibble: bool,
    hex_anchor: usize,
    /// Rows of 16 bytes the hex pane shows: what Page Up and Page Down move.
    hex_page: usize,
    /// Ranges the owner marks (sorted), and the generation they are for.
    marks: (u64, Vec<(Range<usize>, Color32)>),
    /// Scroll the hex pane to the cursor's row on the next frame.
    hex_follow: bool,
    /// Enter types CR LF (raw HTTP/1 heads want CRLF).
    pub enter_crlf: bool,
    pub wrap: bool,
    /// The bytes start in the middle of a message: their line numbers are
    /// not known, so none are drawn.
    pub mid_message: bool,
    /// Home (false) or End (true) was pressed, until the owner takes it: a
    /// message shown in parts goes to its first or last one.
    edge: Option<bool>,
    /// Scroll the text pane to its start or end on the next frame.
    scroll_edge: Option<bool>,
    /// Draw each `§` (the UTF-8 bytes C2 A7, the fuzzer's insertion-point
    /// marker) as one highlighted `§` instead of its two byte symbols. Only
    /// the drawing changes: the bytes, the cursor (still one step per byte)
    /// and the hex pane stay exact.
    pub section_signs: bool,
    /// The bytes are JavaScript and no message: colour them as that, instead
    /// of by what they start with.
    pub script: bool,
    /// Show a "→ Decoder" button (see [`ByteEditor::take_to_decoder`]).
    pub decoder_button: bool,
    /// Show a **Tags** menu that wraps the selection in a transform tag
    /// (editable editors whose bytes are sent with tags expanded). The app
    /// turns it off while the `transform` module is.
    pub tags_button: bool,
    /// The payload library for the **Insert payload** menu (editable
    /// editors only). The app sets it each frame; `None` hides the menu.
    payloads: Option<std::rc::Rc<PayloadLibrary>>,
    /// Offer **Pipe through** (external tools) in the right-click menu; the
    /// app picks it up with [`ByteEditor::take_pipe`].
    pub pipes: bool,
    pipe: Option<PipeAsk>,
    /// Offer **Match and replace…** on a selection in the right-click menu;
    /// the app picks it up with [`ByteEditor::take_rule`].
    rules: bool,
    rule: Option<Range<usize>>,
    /// Offer **Insert OAST payload** (editable editors whose bytes are
    /// sent): whether the `oast` module is on, `None` hides the menu. The
    /// app sets it each frame.
    pub oast: Option<bool>,
    oast_ask: Option<OastAsk>,
    /// URL-encode what is typed in the text pane (the switch in the
    /// toolbar); `None`: not offered.
    pub url_typing: Option<bool>,
    /// The selection (or everything) and its range, when that button was
    /// pressed.
    to_decoder: Option<(Vec<u8>, Range<usize>)>,
    /// The message actions the right-click menu offers (none by default).
    pub actions: Vec<MessageAction>,
    /// The one chosen, until the owner takes it.
    action: Option<MessageAction>,
    /// The right-click menu's last conversion failed: why.
    convert_error: Option<String>,
    /// Offer "Change request method" in the right-click menu (editable
    /// requests: Replay, a held request). See [`crate::method`].
    pub method_change: bool,
    /// The text pane's share of the width beside the hex pane, set by
    /// dragging the line between them (`None`: the default split).
    text_frac: Option<f32>,
    /// Find in the bytes: a search bar under the panes (the `find` shortcut focuses it).
    pub find: FindBar,
    /// Changes whenever the bytes may have changed (for the Find bar).
    generation: u64,
    /// One of the editor's widgets (text, hex, Find field) had focus last
    /// frame: the `find` shortcut opens this editor's Find bar.
    had_focus: bool,
    focused: bool,
    /// As `had_focus`, for the text and hex panes only: the keys that convert
    /// the selection work there, not while typing in the Find field.
    pane_had_focus: bool,
    pane_focused: bool,
    /// The text and cursor before a change that was not typed (the menu, a
    /// button): Ctrl+Z in the text pane goes back to exactly that.
    undo_point: Option<(Range<usize>, String)>,
    /// Another message was loaded: Ctrl+Z must not bring back the last one.
    forget_undo: bool,
    /// Give the text pane the keyboard on the next frame.
    refocus: bool,
}

/// **Insert OAST payload**, picked in an editor's right-click menu.
#[derive(Debug, Clone)]
pub struct OastAsk {
    /// Only the host name, instead of a URL.
    pub host: bool,
    /// The bytes it replaces.
    pub range: Range<usize>,
    /// The editor's [`ByteEditor::generation`] then.
    pub generation: u64,
}

/// Where an editor notes the frame in which one of its widgets had focus.
fn focus_key() -> egui::Id {
    egui::Id::unique("oxytalon-editor-focus")
}

/// Whether an editor had keyboard focus in the previous frame, so Ctrl+F
/// belongs to its Find bar rather than to the app's filter shortcut.
pub fn editor_has_focus(ctx: &egui::Context) -> bool {
    let last: Option<u64> = ctx.data(|d| d.get_temp(focus_key()));
    last.is_some_and(|f| f + 1 >= ctx.cumulative_frame_nr())
}

impl ByteEditor {
    pub fn new(salt: &'static str, read_only: bool) -> Self {
        ByteEditor {
            buf: ByteBuffer::default(),
            pane: None,
            panes: Panes::Both,
            original: Vec::new(),
            salt,
            read_only,
            sel: 0..0,
            push_cursor: true,
            text_range: None,
            low_nibble: false,
            hex_anchor: 0,
            hex_page: 16,
            marks: (0, Vec::new()),
            hex_follow: false,
            enter_crlf: true,
            wrap: true,
            mid_message: false,
            edge: None,
            scroll_edge: None,
            section_signs: false,
            script: false,
            decoder_button: false,
            tags_button: false,
            payloads: None,
            pipes: false,
            pipe: None,
            rules: false,
            rule: None,
            oast: None,
            oast_ask: None,
            url_typing: None,
            to_decoder: None,
            actions: Vec::new(),
            action: None,
            convert_error: None,
            method_change: false,
            text_frac: None,
            find: FindBar {
                open: true,
                ..FindBar::default()
            },
            generation: 0,
            had_focus: false,
            focused: false,
            pane_had_focus: false,
            pane_focused: false,
            undo_point: None,
            forget_undo: false,
            refocus: false,
        }
    }

    /// Draw the background of a request or response pane.
    pub fn with_pane(mut self, pane: crate::theme::MessagePane) -> Self {
        self.pane = Some(pane);
        self
    }

    /// Changes whenever the bytes may have changed: a key for what is
    /// computed from them (the Inspector's sections).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Offer "Change request method" in the right-click menu.
    pub fn with_method_change(mut self) -> Self {
        self.method_change = true;
        self
    }

    /// Offer "→ Decoder" in the toolbar.
    pub fn with_decoder_button(mut self) -> Self {
        self.decoder_button = true;
        self
    }

    /// Offer **Pipe through** in the right-click menu.
    pub fn with_pipes(mut self) -> Self {
        self.pipes = true;
        self
    }

    /// The external tool picked in the right-click menu, once.
    pub fn take_pipe(&mut self) -> Option<PipeAsk> {
        self.pipe.take()
    }

    /// Offer **Match and replace…** on a selection.
    pub fn with_rules(mut self) -> Self {
        self.rules = true;
        self
    }

    /// The bytes a match-and-replace rule was asked for, once.
    pub fn take_rule(&mut self) -> Option<Range<usize>> {
        self.rule.take()
    }

    /// Offer the **URL-encode** switch, off.
    pub fn with_url_typing(mut self) -> Self {
        self.url_typing = Some(false);
        self
    }

    /// The OAST payload asked for in the right-click menu, once.
    pub fn take_oast(&mut self) -> Option<OastAsk> {
        self.oast_ask.take()
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Say under the panes why something asked for here did not happen.
    pub fn fail(&mut self, why: impl Into<String>) {
        self.convert_error = Some(why.into());
    }

    /// The message with one value changed (the Inspector's edit).
    pub fn apply(&mut self, e: crate::inspector_edit::Edited) {
        if self.replace(0..self.buf.len(), &e.message) {
            // The cursor goes there. A selection would open the Inspector's
            // Selection section and move the rows from under the pointer.
            self.select(e.at.end..e.at.end);
        }
    }

    /// The **Pipe through** submenu: the selection, or the whole message,
    /// through an external tool.
    fn pipe_menu(&mut self, ui: &mut egui::Ui) {
        let n = self.buf.len();
        let whole = self.sel.is_empty();
        ui.menu_button("Pipe through", |ui| {
            let lib: Option<std::sync::Arc<PipeLibrary>> = ui.data(|d| d.get_temp(pipes_key()));
            ui.data_mut(|d| d.insert_temp(pipes_open_key(), true));
            let lib = lib.unwrap_or_default();
            ui.label(
                egui::RichText::new(match (self.read_only, whole) {
                    (true, true) => "The whole message; the output opens in a window",
                    (true, false) => "The selection; the output opens in a window",
                    (false, true) => "The output replaces the tool's part of the message",
                    (false, false) => "The output replaces the selection",
                })
                .small()
                .weak(),
            );
            for t in &lib.tools {
                let b = ui
                    .add_enabled(lib.allowed, egui::Button::new(&t.title))
                    .on_hover_text(&t.runs);
                if b.clicked() {
                    self.pipe = Some(PipeAsk {
                        tool: t.id.clone(),
                        title: t.title.clone(),
                        bytes: self.selected_bytes().to_vec(),
                        range: if whole {
                            0..n
                        } else {
                            self.sel.start.min(n)..self.sel.end.min(n)
                        },
                        whole,
                    });
                    ui.close();
                }
            }
            let hint = if lib.tools.is_empty() {
                "No tools yet: add them in Proxy > Settings, External tools"
            } else if !lib.allowed {
                "Switched off: allow them in Proxy > Settings, External tools"
            } else {
                return;
            };
            ui.label(egui::RichText::new(hint).small());
        });
    }

    /// The bytes sent to the Decoder since the last call, with their range.
    pub fn take_to_decoder(&mut self) -> Option<(Vec<u8>, Range<usize>)> {
        self.to_decoder.take()
    }

    /// Send the selection (or everything) to the Decoder, as "→ Decoder"
    /// does: the app picks it up with [`ByteEditor::take_to_decoder`].
    pub fn send_to_decoder(&mut self) {
        let n = self.buf.len();
        let range = if self.sel.is_empty() {
            0..n
        } else {
            self.sel.start.min(n)..self.sel.end.min(n)
        };
        self.to_decoder = Some((self.selected_bytes().to_vec(), range));
    }

    /// The message action chosen in the right-click menu, once.
    pub fn take_action(&mut self) -> Option<MessageAction> {
        self.action.take()
    }

    /// The selected bytes, when something is selected.
    pub fn selected(&self) -> Option<&[u8]> {
        (!self.sel.is_empty()).then(|| self.selected_bytes())
    }

    /// Remember the text as it is, as one step of Ctrl+Z. Called before a
    /// change that the text widget does not see happen.
    fn mark_undo(&mut self) {
        if self.undo_point.is_none() {
            self.undo_point = Some((self.sel.clone(), self.buf.text().to_string()));
        }
    }

    /// Put `with` in place of `range` and select it. Returns false when
    /// read-only or the range is outside the bytes.
    pub fn replace(&mut self, range: Range<usize>, with: &[u8]) -> bool {
        if self.read_only || range.start > range.end || range.end > self.buf.len() {
            return false;
        }
        self.mark_undo();
        self.buf.splice(range.clone(), with);
        self.generation += 1;
        self.sel = range.start..range.start + with.len();
        self.push_cursor = true;
        true
    }

    /// Offer the **Insert payload** menu from this library (editable
    /// editors only). Called each frame; the library is shared by `Rc`, so
    /// this is cheap.
    pub fn set_payloads(&mut self, library: std::rc::Rc<PayloadLibrary>) {
        self.payloads = Some(library);
    }

    /// Offer the **Tags** menu (see [`ByteEditor::tags_button`]).
    pub fn with_tags_button(mut self) -> Self {
        self.tags_button = true;
        self
    }

    /// Mark ranges of the bytes as they are now, sorted by start; other
    /// bytes drop the marks.
    pub fn set_marks(&mut self, marks: Vec<(Range<usize>, Color32)>) {
        self.marks = (self.generation, marks);
    }

    /// The marks that touch `range`.
    fn marks_in(&self, range: Range<usize>) -> &[(Range<usize>, Color32)] {
        if self.marks.0 != self.generation {
            return &[];
        }
        let m = &self.marks.1;
        &m[..m.partition_point(|(r, _)| r.start < range.end)]
    }

    /// Select `range` (clamped to the bytes) and scroll to it.
    pub fn select(&mut self, range: Range<usize>) {
        let n = self.buf.len();
        self.sel = range.start.min(n)..range.end.min(n).max(range.start.min(n));
        self.push_cursor = true;
        self.hex_follow = true;
    }

    /// Put the cursor at the start or the end of the bytes and show it.
    pub fn go_to_edge(&mut self, end: bool) {
        let at = if end { self.buf.len() } else { 0 };
        self.select(at..at);
        self.scroll_edge = Some(end);
    }

    /// Home (false) or End (true), when it was pressed in the panes.
    pub fn take_edge(&mut self) -> Option<bool> {
        self.edge.take()
    }

    /// Wrap the selection in transform tag `t` (see [`crate::tags::parts`]).
    pub fn wrap_in_tag(&mut self, t: &oxytalon_transform::TagInfo) -> bool {
        let (before, after) = crate::tags::parts(t);
        self.wrap_selection(&before, &after)
    }

    /// Draw `§` markers as one symbol (see [`ByteEditor::section_signs`]).
    pub fn with_section_signs(mut self) -> Self {
        self.section_signs = true;
        self
    }

    /// Load new bytes; they become the "unmodified" reference.
    pub fn set(&mut self, b: Vec<u8>) {
        if self.buf.bytes() != b.as_slice() {
            self.undo_point = None;
            self.forget_undo = true;
        }
        self.original = b.clone();
        self.buf = ByteBuffer::new(b);
        self.sel = 0..0;
        self.push_cursor = true;
        self.low_nibble = false;
        self.generation += 1;
        // New bytes: show the first hit of an open search.
        self.find.jump = true;
    }

    /// Load bytes that are not the saved ones (another version of the
    /// request): the "unmodified" reference stays, so they count as edits.
    pub fn load(&mut self, b: Vec<u8>) {
        let saved = std::mem::take(&mut self.original);
        self.set(b);
        self.original = saved;
    }

    /// `saved` is what is stored now; the bytes shown stay as they are.
    pub fn set_saved(&mut self, saved: &[u8]) {
        self.original = saved.to_vec();
    }

    /// Open the Find bar on `search` (History's match bar hands its search
    /// to the flow viewer this way); the first hit is selected. An empty
    /// search leaves the bar as it is.
    pub fn set_search(&mut self, search: &Search) {
        if search.is_empty() {
            return;
        }
        if self.find.search != *search || !self.find.open {
            self.find.search = search.clone();
            self.find.open = true;
            self.find.jump = true;
        }
    }

    pub fn revert(&mut self) {
        let o = self.original.clone();
        let forget = self.forget_undo;
        self.mark_undo();
        let before = self.undo_point.take();
        self.set(o);
        // The same message: Ctrl+Z brings the edits back.
        self.undo_point = before;
        self.forget_undo = forget;
    }

    pub fn bytes(&self) -> &[u8] {
        self.buf.bytes()
    }

    /// The bytes that are stored.
    pub fn original(&self) -> &[u8] {
        &self.original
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
        self.mark_undo();
        self.buf.splice(b..b, end);
        self.buf.splice(a..a, start);
        self.generation += 1;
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
            self.mark_undo();
            self.buf = ByteBuffer::new(out);
            self.generation += 1;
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
        self.had_focus = std::mem::take(&mut self.focused);
        if self.had_focus && crate::keymap::take_find(ui.ctx()) {
            self.find.open = true;
            self.find.focus = true;
        }
        let mut converted = false;
        self.pane_had_focus = std::mem::take(&mut self.pane_focused);
        if self.pane_had_focus {
            for i in crate::keymap::take_convert(ui.ctx()) {
                converted |= self.convert_selection(i);
            }
        }
        let changed = match self.pane {
            Some(pane) => {
                let fill = crate::theme::pane_color(ui.ctx(), ui.visuals(), pane);
                egui::Frame::new()
                    .fill(fill)
                    .corner_radius(ui.visuals().widgets.noninteractive.corner_radius)
                    .show(ui, |ui| {
                        // The syntax colours are checked against this.
                        ui.visuals_mut().text_edit_bg_color = Some(fill);
                        self.show_inner(ui)
                    })
                    .inner
            }
            None => self.show_inner(ui),
        };
        if self.focused {
            let frame = ui.ctx().cumulative_frame_nr();
            ui.ctx().data_mut(|d| d.insert_temp(focus_key(), frame));
        }
        changed || converted
    }

    /// Put the selection through a step of [`crate::selection::CONVERSIONS`]
    /// and select the result. What stands in the way is shown above the
    /// bytes. Returns true when the bytes were replaced.
    fn convert_selection(&mut self, index: usize) -> bool {
        let (_, label, op) = crate::selection::CONVERSIONS[index];
        let n = self.buf.len();
        let r = self.sel.start.min(n)..self.sel.end.min(n);
        let out = if self.read_only {
            Err("this message is read-only; send it to Replay to change it".to_string())
        } else if r.is_empty() {
            Err("select what to convert first".to_string())
        } else {
            crate::selection::convert_or_say(op, &self.buf.bytes()[r.clone()])
        };
        match out {
            Ok(out) => {
                self.convert_error = None;
                self.hex_follow = true;
                self.replace(r, &out)
            }
            Err(e) => {
                self.convert_error = Some(format!("{label}: {e}"));
                false
            }
        }
    }

    fn show_inner(&mut self, ui: &mut egui::Ui) -> bool {
        let before = self.buf.len();
        let mut changed = false;
        ui.horizontal(|ui| {
            let n = self.buf.len();
            let body = bytes::body_len(self.buf.bytes())
                .map(|b| format!(" · body {b}"))
                .unwrap_or_default();
            let selection = if self.sel.is_empty() {
                "none".to_string()
            } else {
                let s = &self.sel;
                format!("{}..{} ({} bytes)", s.start, s.end, s.len())
            };
            let status = format!(
                "{n} bytes{body} · cursor {0} (0x{0:x}) · selection {selection}",
                self.sel.start
            );
            let modified = !self.read_only && self.is_modified();
            // On a narrow editor the two Copy buttons go: the right-click
            // menu has them too.
            let roomy = self.read_only || ui.available_width() >= crate::panes::z(760.0);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.panes != Panes::Hex {
                    ui.checkbox(&mut self.wrap, "Wrap");
                    let mut on = line_numbers(ui.ctx());
                    if ui
                        .checkbox(&mut on, "Lines")
                        .on_hover_text("Number the lines, in every request and response")
                        .changed()
                    {
                        set_line_numbers(ui.ctx(), on);
                    }
                }
                if !self.read_only {
                    if let Some(on) = &mut self.url_typing {
                        ui.checkbox(on, "URL-encode").on_hover_text(
                            "URL-encode what you type in the text: a space becomes %20, & \
                             becomes %26. Enter and pasted text stay as they are.",
                        );
                    }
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
                if self.tags_button && !self.read_only {
                    let mut picked = None;
                    ui.menu_button("Tags ▾", |ui| {
                        ui.label(
                            egui::RichText::new("Wrap the selection in a transform tag")
                                .small()
                                .weak(),
                        );
                        for (category, tags) in crate::tags::by_category() {
                            ui.menu_button(category, |ui| {
                                for t in tags {
                                    if ui
                                        .button(egui::RichText::new(t.name).monospace())
                                        .on_hover_text(crate::tags::hover(t))
                                        .clicked()
                                    {
                                        picked = Some(t);
                                        ui.close();
                                    }
                                }
                            });
                        }
                    })
                    .response
                    .on_hover_text(
                        "Wrap the selection in a transform tag such as <@base64>..</@base64>. \
                         Tags are expanded when the request is sent with \"Expand tags\" on; \
                         the Transform view previews them.",
                    );
                    if let Some(t) = picked {
                        changed |= self.wrap_in_tag(t);
                    }
                }
                if self.decoder_button
                    && ui
                        .button("→ Decoder")
                        .on_hover_text("Send the selection (or everything) to the Decoder")
                        .clicked()
                {
                    self.send_to_decoder();
                }
                if roomy
                    && ui
                    .button("Copy hex")
                    .on_hover_text("Copy the selection (or everything) as hex")
                    .clicked()
                {
                    ui.ctx().copy_text(hex_string(self.selected_bytes()));
                }
                if roomy
                    && ui
                    .button("Copy text")
                    .on_hover_text("Copy the selection (or everything) as UTF-8 text, invalid bytes replaced")
                    .clicked()
                {
                    ui.ctx().copy_text(bytes::lossy(self.selected_bytes()));
                }
                // What the buttons leave free: cut off, never under them.
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    if modified {
                        ui.label(egui::RichText::new("modified").small().color(MARKER));
                    }
                    ui.add(egui::Label::new(egui::RichText::new(status).small()).truncate());
                });
            });
        });
        if let Some(e) = &self.convert_error {
            let r = ui.label(egui::RichText::new(format!("⚠ {e}")).small().color(MARKER));
            if r.on_hover_text("Click to hide").clicked() {
                self.convert_error = None;
            }
        }
        self.refresh_hits();
        // The panes take the space left above the Find bar, which sits at
        // the bottom like a find bar in a browser or Burp's message editor.
        let bar_h = if self.find.open {
            ui.spacing().interact_size.y + ui.spacing().item_spacing.y * 2.0 + 4.0
        } else {
            0.0
        };
        let avail = ui.available_size();
        let full = Vec2::new(avail.x, (avail.y - bar_h).max(crate::panes::z(40.0)));
        let cw = ui.fonts_mut(|f| f.glyph_width(&crate::fonts::editor(FONT), '0'));
        ui.allocate_ui(full, |ui| {
            ui.set_min_size(full);
            match self.panes {
                Panes::Text => changed |= self.text_pane(ui),
                Panes::Hex => changed |= self.hex_pane(ui, cw),
                Panes::Both => {
                    // The hex pane gets its natural width when it can; it
                    // scrolls sideways when the text pane would get less than
                    // 40% of the space.
                    // The line between them is dragged to move the split;
                    // a double-click puts it back.
                    let hex_w = (cw * 77.0 + 16.0).min(full.x * 0.6);
                    let text_w = split_width(full.x, hex_w, self.text_frac);
                    ui.horizontal_top(|ui| {
                        ui.set_height(full.y);
                        ui.allocate_ui(Vec2::new(text_w, full.y), |ui| {
                            changed |= self.text_pane(ui);
                        });
                        let (rect, r) = ui.allocate_exact_size(
                            Vec2::new(SPLIT_HANDLE, full.y),
                            egui::Sense::click_and_drag(),
                        );
                        let r = r.on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
                        let stroke = if r.hovered() || r.dragged() {
                            ui.visuals().widgets.hovered.fg_stroke
                        } else {
                            ui.visuals().widgets.noninteractive.bg_stroke
                        };
                        ui.painter().vline(rect.center().x, rect.y_range(), stroke);
                        if r.double_clicked() {
                            self.text_frac = None;
                        } else if r.dragged() && full.x > 0.0 {
                            let w = split_width(
                                full.x,
                                hex_w,
                                Some((text_w + r.drag_delta().x) / full.x),
                            );
                            self.text_frac = Some(w / full.x);
                        }
                        ui.allocate_ui(Vec2::new(ui.available_width(), full.y), |ui| {
                            changed |= self.hex_pane(ui, cw);
                        });
                    });
                }
            }
        });
        self.find.scroll = false;
        if self.find.open {
            self.find_row(ui);
        }
        let changed = changed || before != self.buf.len();
        if changed {
            self.generation += 1;
        }
        changed
    }

    /// The Find bar: the search field (Enter: next, Shift+Enter: previous),
    /// Regex and Case, previous/next, and how many hits.
    fn find_row(&mut self, ui: &mut egui::Ui) {
        let mut step: Option<bool> = None;
        ui.horizontal(|ui| {
            // Options behind a gear, as in Burp's message editor.
            let mut options_changed = false;
            ui.menu_button("⚙", |ui| {
                options_changed |= ui
                    .checkbox(&mut self.find.search.case, "Case sensitive")
                    .changed();
                options_changed |= ui
                    .checkbox(&mut self.find.search.regex, "Regex")
                    .on_hover_text("A regular expression (Rust regex syntax), matched on the bytes")
                    .changed();
            })
            .response
            .on_hover_text("Search options: case sensitive, regex");
            if options_changed {
                self.find.jump = true;
            }
            let any = !self.find.hits.is_empty();
            if ui
                .add_enabled(any, egui::Button::new("◀"))
                .on_hover_text("Previous match (Shift+Enter)")
                .clicked()
            {
                step = Some(false);
            }
            if ui
                .add_enabled(any, egui::Button::new("▶"))
                .on_hover_text("Next match (Enter)")
                .clicked()
            {
                step = Some(true);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let (n, cur) = self.find.status();
                if let Some(e) = &self.find.error {
                    ui.label(
                        egui::RichText::new(e)
                            .small()
                            .color(Color32::from_rgb(230, 90, 80)),
                    );
                } else {
                    let more = if n >= find::MAX_HITS { "+" } else { "" };
                    let text = match cur {
                        Some(c) if n > 0 => format!("{} of {n}{more}", c + 1),
                        _ => format!("{n}{more} highlights"),
                    };
                    ui.label(egui::RichText::new(text).small());
                }
                let mut hint = String::from("Search");
                if self.find.search.regex {
                    hint.push_str(" (regex)");
                }
                if self.find.search.case {
                    hint.push_str(" (case)");
                }
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.find.search.text)
                        .id_salt(("find", self.salt))
                        .hint_text(hint)
                        .desired_width(ui.available_width())
                        .font(crate::fonts::code(13.0)),
                );
                if self.find.focus {
                    r.request_focus();
                    self.find.focus = false;
                }
                self.focused |= r.has_focus();
                if r.changed() {
                    self.find.jump = true;
                }
                if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                    step = Some(!ui.input(|i| i.modifiers.shift));
                    r.request_focus();
                }
                if r.has_focus() && ui.input(|i| i.key_pressed(Key::Escape)) {
                    self.find.search.text.clear();
                    self.find.jump = true;
                }
            });
        });
        if let Some(forward) = step {
            self.refresh_hits();
            self.step_hit(forward);
        }
        if step.is_some() || self.find.jump || self.find.focus {
            ui.ctx().request_repaint();
        }
    }

    /// Compute the hits again when the search or the bytes changed; jump to
    /// the first one when asked to.
    fn refresh_hits(&mut self) {
        if !self.find.open {
            if !self.find.hits.is_empty() {
                self.find.hits.clear();
                self.find.current = None;
                self.find.computed = None;
            }
            return;
        }
        let key = (self.find.search.clone(), self.generation);
        if self.find.computed.as_ref() != Some(&key) {
            match find::hits(self.buf.bytes(), &self.find.search) {
                Ok(h) => {
                    self.find.hits = h;
                    self.find.error = None;
                }
                Err(e) => {
                    self.find.hits.clear();
                    self.find.error = Some(e);
                }
            }
            // Keep the current hit where it was when the bytes were edited.
            self.find.current = self
                .find
                .current
                .filter(|&c| c < self.find.hits.len() && !self.find.jump);
            self.find.computed = Some(key);
        }
        if self.find.jump {
            self.find.jump = false;
            self.find.current = None;
            if !self.find.hits.is_empty() {
                self.step_hit(true);
            }
        }
    }

    /// Select the next (or previous) hit, wrapping around, and scroll to it.
    fn step_hit(&mut self, forward: bool) {
        let n = self.find.hits.len();
        if n == 0 {
            return;
        }
        let next = match (self.find.current, forward) {
            (None, true) => 0,
            (None, false) => n - 1,
            (Some(c), true) => (c + 1) % n,
            (Some(c), false) => (c + n - 1) % n,
        };
        self.find.current = Some(next);
        self.sel = self.find.hits[next].clone();
        self.push_cursor = true;
        self.find.scroll = true;
    }

    fn selected_bytes(&self) -> &[u8] {
        let b = self.buf.bytes();
        if self.sel.is_empty() {
            b
        } else {
            &b[self.sel.start.min(b.len())..self.sel.end.min(b.len())]
        }
    }

    /// "Change body encoding": the request's body as another format.
    fn encoding_menu(&mut self, ui: &mut egui::Ui) -> bool {
        use crate::body_encoding::{OFFERED, change, current};
        let now = match current(self.buf.bytes()) {
            Ok(f) => f,
            Err(why) => {
                ui.add_enabled(false, egui::Button::new("Change body encoding"))
                    .on_disabled_hover_text(why);
                return false;
            }
        };
        let mut picked = None;
        ui.menu_button("Change body encoding", |ui| {
            for (f, label) in OFFERED {
                let there = f == now;
                let label = if there {
                    format!("{label} (now)")
                } else {
                    label.to_string()
                };
                if ui.add_enabled(!there, egui::Button::new(label)).clicked() {
                    picked = Some(f);
                    ui.close();
                }
            }
        });
        let Some(to) = picked else { return false };
        match change(self.buf.bytes(), to) {
            Ok((out, notes)) => {
                let n = self.buf.len();
                let changed = self.replace(0..n, &out);
                self.select(0..0);
                self.convert_error = (!notes.is_empty()).then(|| notes.join(" "));
                changed
            }
            Err(why) => {
                self.convert_error = Some(format!("Body encoding not changed: {why}"));
                false
            }
        }
    }

    /// The right-click menu. When it changed the message, or asked for
    /// something to put into it, the text pane gets the keyboard back, so
    /// Ctrl+Z works at once. Returns true when the bytes changed.
    fn context_menu(&mut self, ui: &mut egui::Ui) -> bool {
        let asked = self.oast_ask.is_some() || self.pipe.is_some();
        let changed = self.menu_items(ui);
        let asks = !asked && (self.oast_ask.is_some() || self.pipe.is_some());
        if !self.read_only && self.panes != Panes::Hex && (changed || asks) {
            self.refocus = true;
            ui.ctx().request_repaint();
        }
        changed
    }

    /// The items of the right-click menu, Burp-style: they act on the
    /// selection, or on the whole message when nothing is selected.
    /// Returns true when the bytes changed.
    fn menu_items(&mut self, ui: &mut egui::Ui) -> bool {
        let mut changed = false;
        let n = self.buf.len();
        let has_sel = !self.sel.is_empty();
        ui.label(
            egui::RichText::new(if has_sel {
                format!(
                    "Selection: {} (0x{:x}) bytes",
                    self.sel.len(),
                    self.sel.len()
                )
            } else {
                format!("Whole message: {n} bytes (nothing selected)")
            })
            .small()
            .weak(),
        );
        let sends: Vec<MessageAction> = self
            .actions
            .iter()
            .copied()
            .filter(|a| !a.is_copy())
            .collect();
        if !sends.is_empty() {
            ui.separator();
            for a in sends {
                if ui.button(a.label()).clicked() {
                    self.action = Some(a);
                    ui.close();
                }
            }
        }
        if self.method_change && !self.read_only {
            let target = crate::method::target_method(self.buf.bytes());
            let label = match target {
                Some(m) => format!("Change request method (to {m})"),
                None => "Change request method".to_string(),
            };
            match crate::method::change_method(self.buf.bytes()) {
                Ok(out) => {
                    if ui
                        .button(label)
                        .on_hover_text(
                            "GET becomes POST with the query string as a form body; \
                             another method becomes GET with its form body in the query string",
                        )
                        .clicked()
                    {
                        let n = self.buf.len();
                        changed |= self.replace(0..n, &out);
                        self.select(0..0);
                        ui.close();
                    }
                }
                Err(why) => {
                    ui.add_enabled(false, egui::Button::new(label))
                        .on_disabled_hover_text(why);
                }
            }
        }
        if self.method_change && !self.read_only {
            changed |= self.encoding_menu(ui);
        }
        if self.decoder_button
            && ui
                .button("Send to Decoder")
                .on_hover_text("The selection, or the whole message")
                .clicked()
        {
            self.send_to_decoder();
            ui.close();
        }
        if self.pipes {
            self.pipe_menu(ui);
        }
        ui.separator();
        if !self.read_only && ui.add_enabled(has_sel, egui::Button::new("Cut")).clicked() {
            ui.ctx().copy_text(bytes::lossy(self.selected_bytes()));
            let r = self.sel.start.min(n)..self.sel.end.min(n);
            changed |= self.replace(r, b"");
            ui.close();
        }
        if ui
            .button(if has_sel { "Copy" } else { "Copy message" })
            .on_hover_text("As UTF-8 text, invalid bytes replaced")
            .clicked()
        {
            ui.ctx().copy_text(bytes::lossy(self.selected_bytes()));
            ui.close();
        }
        if ui.button("Copy as hex").clicked() {
            ui.ctx().copy_text(hex_string(self.selected_bytes()));
            ui.close();
        }
        ui.menu_button("Copy encoded as", |ui| {
            for (label, codec) in [
                ("URL encoding", oxytalon_codec::Codec::Url),
                ("Base64", oxytalon_codec::Codec::Base64),
                ("Base64 URL", oxytalon_codec::Codec::Base64Url),
                ("HTML encoding", oxytalon_codec::Codec::Html),
            ] {
                if ui.button(label).clicked() {
                    let op = oxytalon_codec::Op::encode(codec);
                    if let Ok(out) = crate::selection::convert(op, self.selected_bytes()) {
                        ui.ctx().copy_text(bytes::lossy(&out));
                    }
                    ui.close();
                }
            }
        });
        for a in self.actions.clone() {
            if a.is_copy() && ui.button(a.label()).clicked() {
                self.action = Some(a);
                ui.close();
            }
        }
        if !self.read_only && ui.button("Paste").clicked() {
            if let Ok(text) = arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
                self.mark_undo();
                let at = self.buf.paste(self.sel.clone(), &text);
                self.sel = at..at;
                self.push_cursor = true;
                self.generation += 1;
                changed = true;
            }
            ui.close();
        }
        if ui.button("Select all").clicked() {
            self.select(0..n);
            ui.close();
        }
        if has_sel
            && self.sel.len() <= 256
            && ui
                .button("Find selection")
                .on_hover_text("Search the message for the selected text")
                .clicked()
        {
            self.find.open = true;
            self.find.search.text = bytes::lossy(self.selected_bytes());
            self.find.search.regex = false;
            self.find.focus = true;
            ui.close();
        }
        if self.rules
            && ui
                .add_enabled(has_sel, egui::Button::new("Match and replace…"))
                .on_hover_text("A new proxy rule that matches the selection, to fill in and save")
                .on_disabled_hover_text("Select the text the rule should match first")
                .clicked()
        {
            self.rule = Some(self.sel.start.min(n)..self.sel.end.min(n));
            ui.close();
        }
        if !self.read_only {
            ui.separator();
            ui.menu_button("Convert selection", |ui| {
                if !has_sel {
                    ui.label(
                        egui::RichText::new("Select the bytes to convert first")
                            .small()
                            .weak(),
                    );
                }
                for (i, (_, label, op)) in crate::selection::CONVERSIONS.iter().enumerate() {
                    let key = crate::keymap::convert_label(ui.ctx(), i);
                    let mut button = egui::Button::new(*label);
                    if !key.is_empty() {
                        button = button.shortcut_text(key);
                    }
                    if ui
                        .add_enabled(has_sel, button)
                        .on_hover_text(op.codec.describe())
                        .clicked()
                    {
                        changed |= self.convert_selection(i);
                        ui.close();
                    }
                }
            });
            if self.tags_button {
                let mut picked = None;
                ui.menu_button("Wrap in transform tag", |ui| {
                    for (category, tags) in crate::tags::by_category() {
                        ui.menu_button(category, |ui| {
                            for t in tags {
                                if ui
                                    .button(egui::RichText::new(t.name).monospace())
                                    .on_hover_text(crate::tags::hover(t))
                                    .clicked()
                                {
                                    picked = Some(t);
                                    ui.close();
                                }
                            }
                        });
                    }
                });
                if let Some(t) = picked {
                    changed |= self.wrap_in_tag(t);
                }
            }
            if let Some(on) = self.oast {
                self.oast_menu(ui, on);
            }
            if let Some(lib) = self.payloads.clone().filter(|l| !l.groups.is_empty()) {
                {
                    let mut pick: Option<Vec<u8>> = None;
                    ui.menu_button("Insert payload", |ui| {
                        if !has_sel {
                            ui.label(
                                egui::RichText::new(
                                    "Replaces the selection, or inserts at the cursor",
                                )
                                .small()
                                .weak(),
                            );
                        }
                        for g in &lib.groups {
                            ui.menu_button(format!("{} ({})", g.title, g.items.len()), |ui| {
                                egui::ScrollArea::vertical()
                                    .max_height(360.0)
                                    .show(ui, |ui| {
                                        for p in &g.items {
                                            let label = payload_label(p);
                                            if ui
                                                .button(egui::RichText::new(label).monospace())
                                                .clicked()
                                            {
                                                pick = Some(p.clone());
                                                ui.close();
                                            }
                                        }
                                    });
                            });
                        }
                    });
                    if let Some(bytes) = pick {
                        let r = self.sel.start.min(n)..self.sel.end.min(n);
                        let len = bytes.len();
                        changed |= self.replace(r.clone(), &bytes);
                        self.select(r.start..r.start + len);
                    }
                }
            }
        }
        changed
    }

    /// **Insert OAST payload**: a fresh callback address in place of the
    /// selection, or at the cursor.
    fn oast_menu(&mut self, ui: &mut egui::Ui, on: bool) {
        ui.add_enabled_ui(on, |ui| {
            ui.menu_button("Insert OAST payload", |ui| {
                for (label, host) in [("As a URL", false), ("As a host name", true)] {
                    if ui.button(label).clicked() {
                        let n = self.buf.len();
                        self.oast_ask = Some(OastAsk {
                            host,
                            range: self.sel.start.min(n)..self.sel.end.min(n),
                            generation: self.generation,
                        });
                        ui.close();
                    }
                }
            })
            .response
            .on_hover_text(
                "A new address of your OAST provider; who calls it shows in the Collaborator",
            )
            .on_disabled_hover_text(
                "The module Collaborator (OAST) is off: switch it on in Project > Modules",
            );
        });
    }

    /// With the **URL-encode** switch on, turn the characters typed into
    /// the focused text pane into their URL encoding before it takes them.
    fn encode_typing(&self, ui: &egui::Ui, id: egui::Id) {
        if self.url_typing != Some(true) || !ui.memory(|m| m.has_focus(id)) {
            return;
        }
        let encoded = |t: &str| -> String {
            let mut out = String::new();
            for c in t.chars() {
                let mut b = [0; 4];
                let c = c.encode_utf8(&mut b);
                if self.section_signs && c == "§" {
                    // A payload marker, not text of the request.
                    out.push('§');
                } else {
                    let e = oxytalon_codec::text::url_encode_component(c.as_bytes());
                    out.push_str(&String::from_utf8_lossy(&e));
                }
            }
            out
        };
        ui.input_mut(|i| {
            for e in &mut i.events {
                if let egui::Event::Text(t) | egui::Event::Ime(egui::ImeEvent::Commit(t)) = e
                    // Some systems send Enter as text.
                    && t != "\n"
                    && t != "\r"
                {
                    *t = encoded(t);
                }
            }
        });
    }

    fn text_pane(&mut self, ui: &mut egui::Ui) -> bool {
        let id = ui.make_persistent_id(("raw-text", self.salt));
        self.push_undo(ui.ctx(), id);
        if std::mem::take(&mut self.refocus) {
            ui.memory_mut(|m| m.request_focus(id));
        }
        if self.push_cursor {
            let mut state = egui::text_edit::TextEditState::load(ui.ctx(), id).unwrap_or_default();
            state.cursor.set_char_range(Some(CCursorRange::two(
                CCursor::new(self.sel.start),
                CCursor::new(self.sel.end),
            )));
            state.store(ui.ctx(), id);
            self.push_cursor = false;
            self.text_range = Some(self.sel.clone());
        }
        let wrap = self.wrap;
        let section_signs = self.section_signs;
        let script = self.script;
        // Colour the byte markers, and the message's syntax (start line,
        // headers, HTML, scripts, JSON, CSS) in the scheme in use.
        let palette = crate::syntax::palette(ui);
        let text_color = crate::text_color::editor(ui);
        let marker = crate::text_color::legible(ui.visuals(), MARKER);
        let sign = crate::text_color::legible(ui.visuals(), SIGN);
        let mut layouter = |ui: &egui::Ui, buf: &dyn egui::TextBuffer, wrap_width: f32| {
            let mut job = LayoutJob::default();
            if wrap {
                job.wrap.max_width = wrap_width;
            }
            let font = crate::fonts::editor(FONT);
            let formats = [
                TextFormat::simple(font.clone(), text_color),
                TextFormat::simple(font.clone(), marker),
                TextFormat {
                    background: SIGN.gamma_multiply(0.25),
                    ..TextFormat::simple(font, sign)
                },
                // The second byte of a `§`: nearly no width, not visible.
                TextFormat::simple(FontId::monospace(1.0), Color32::TRANSPARENT),
            ];
            let text = buf.as_str();
            let spans = palette
                .map(|_| match script {
                    true => crate::syntax::code_spans(text, false),
                    false => crate::syntax::spans(text),
                })
                .unwrap_or_default();
            let mut next = 0;
            // Where the current run starts in `text`.
            let mut at = 0;
            for (kind, run) in display_runs(text, section_signs) {
                let src_len = if kind == Run::Sign {
                    // `§` (2 bytes) stands for one Braille character (3).
                    3 * run.chars().count()
                } else {
                    run.len()
                };
                match (kind, palette) {
                    (Run::Plain, Some(p)) => {
                        for (piece, tok) in split_run(&run, at, &spans, &mut next) {
                            let mut f = formats[0].clone();
                            if let Some(t) = tok {
                                f.color = p.color(t);
                            }
                            job.append(piece, 0.0, f);
                        }
                    }
                    _ => job.append(&run, 0.0, formats[kind as usize].clone()),
                }
                at += src_len;
            }
            ui.fonts_mut(|f| f.layout_job(job))
        };
        let mut changed = false;
        let read_only = self.read_only;
        // The line numbers stand beside the text, not in it: they stay in
        // view when it scrolls sideways, and are never selected or copied.
        let number_font = crate::fonts::editor(NUMBER_FONT);
        let gutter = if line_numbers(ui.ctx()) && !self.mid_message {
            let lines = 1 + self.buf.bytes().iter().filter(|b| **b == b'\n').count();
            let digits = lines.ilog10().max(1) + 1;
            let digit = ui.fonts_mut(|f| f.glyph_width(&number_font, '0'));
            digit * digits as f32 + crate::panes::z(8.0)
        } else {
            0.0
        };
        let mut numbers = Vec::new();
        let area = ui.available_rect_before_wrap();
        let text_area = area.with_min_x(area.left() + gutter);
        ui.scope_builder(egui::UiBuilder::new().max_rect(text_area), |ui| {
            egui::ScrollArea::both()
                .id_salt(("raw-scroll", self.salt))
                .auto_shrink(false)
                .show(ui, |ui| {
                    if !read_only && self.exact_paste(ui, id) {
                        changed = true;
                    }
                    if !read_only {
                        self.encode_typing(ui, id);
                    }
                    let mut edit_text = self.buf.text().to_string();
                    let mut view_text: &str = self.buf.text();
                    let widget = if read_only {
                        egui::TextEdit::multiline(&mut view_text)
                    } else {
                        egui::TextEdit::multiline(&mut edit_text)
                    };
                    let commands = ui.ctx().output(|o| o.commands.len());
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
                    // It copies what it draws; what others get is the text.
                    ui.ctx().output_mut(|o| {
                        for c in &mut o.commands[commands..] {
                            use egui::OutputCommand::{CopyText, TextSelectionSettled};
                            if let CopyText(t) | TextSelectionSettled(t) = c {
                                *t = bytes::copied(&bytes::decode(t));
                            }
                        }
                    });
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
                    let marks = self.marks_in(0..self.buf.len());
                    if !marks.is_empty() {
                        let starts = row_starts(&out.galley);
                        let clip = ui.clip_rect();
                        for (m, fill) in marks {
                            for r in range_rects(&out.galley, &starts, m.clone()) {
                                let r = r.translate(out.galley_pos.to_vec2());
                                if r.intersects(clip) {
                                    painter.rect_filled(r, 0.0, *fill);
                                }
                            }
                        }
                    }
                    // Find: every hit in view, the current one outlined, and
                    // scroll to it when it was just chosen.
                    if !self.find.hits.is_empty() {
                        let starts = row_starts(&out.galley);
                        let clip = ui.clip_rect();
                        let origin = out.galley_pos.to_vec2();
                        for (k, h) in self.find.hits.iter().enumerate() {
                            let current = self.find.current == Some(k);
                            for r in range_rects(&out.galley, &starts, h.clone()) {
                                let r = r.translate(origin);
                                if current && self.find.scroll {
                                    ui.scroll_to_rect(r, Some(egui::Align::Center));
                                }
                                if !r.intersects(clip) {
                                    continue;
                                }
                                painter.rect_filled(r, 0.0, HIT);
                                if current {
                                    painter.rect_stroke(
                                        r,
                                        0.0,
                                        Stroke::new(1.5, HIT_CURRENT),
                                        egui::StrokeKind::Outside,
                                    );
                                }
                            }
                        }
                    }
                    if gutter > 0.0 {
                        let view = ui.clip_rect().y_range();
                        numbers = numbered_rows(&out.galley, out.galley_pos.y, view);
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
                    self.focused |= out.response.has_focus();
                    self.pane_focused |= out.response.has_focus();
                    // A right-click must not move the cursor (TextEdit treats
                    // any press as one): put the selection back, so the menu
                    // acts on what was selected.
                    let right = out.response.hovered() && secondary_press(ui);
                    if right {
                        let mut state =
                            egui::text_edit::TextEditState::load(ui.ctx(), id).unwrap_or_default();
                        state.cursor.set_char_range(Some(CCursorRange::two(
                            CCursor::new(self.sel.start),
                            CCursor::new(self.sel.end),
                        )));
                        state.store(ui.ctx(), id);
                        self.text_range = Some(self.sel.clone());
                    }
                    out.response
                        .context_menu(|ui| changed |= self.context_menu(ui));
                    if right {
                        // The selection stays as it was.
                    } else if !read_only && out.response.changed() {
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
                    {
                        let [a, b] = r.sorted_cursors();
                        let range = a.index.0..b.index.0;
                        if out.response.has_focus() || self.text_range.as_ref() != Some(&range) {
                            self.sel = range.clone();
                        }
                        self.text_range = Some(range);
                    }
                    // Home and End go to the ends of the message, not of the
                    // line (TextEdit's own, which Alt keeps).
                    if out.response.has_focus()
                        && let Some(r) = out.cursor_range
                        && let Some((end, shift)) = ui.input(|i| {
                            i.events.iter().rev().find_map(|e| match e {
                                egui::Event::Key {
                                    key: key @ (Key::Home | Key::End),
                                    pressed: true,
                                    modifiers: m,
                                    ..
                                } => (!m.alt).then_some((*key == Key::End, m.shift)),
                                _ => None,
                            })
                        })
                    {
                        let to = if end {
                            out.galley.end()
                        } else {
                            out.galley.begin()
                        };
                        let mut range = CCursorRange::one(to);
                        if shift {
                            range.secondary = r.secondary;
                        } else {
                            self.edge = Some(end);
                        }
                        let mut state =
                            egui::text_edit::TextEditState::load(ui.ctx(), id).unwrap_or_default();
                        state.cursor.set_char_range(Some(range));
                        state.store(ui.ctx(), id);
                        let [a, b] = range.sorted_cursors();
                        self.sel = a.index.0..b.index.0;
                        self.text_range = Some(self.sel.clone());
                        self.scroll_edge = Some(end);
                    }
                    if let Some(end) = self.scroll_edge.take() {
                        let to = if end {
                            out.galley.end()
                        } else {
                            out.galley.begin()
                        };
                        let mut r = out.galley.pos_from_cursor(to);
                        r = r.translate(out.galley_pos.to_vec2());
                        // With the margin around the text.
                        if end {
                            r.max.y = r.max.y.max(out.response.rect.bottom());
                        } else {
                            r.min = out.response.rect.min;
                        }
                        ui.scroll_to_rect(r, None);
                        ui.ctx().request_repaint();
                    }
                    // Page Up and Page Down: the cursor and the view move by a
                    // screen.
                    if out.response.has_focus()
                        && let Some(r) = out.cursor_range
                        && let Some((down, shift)) = ui.input(|i| {
                            let shift = i.modifiers.shift;
                            if i.key_pressed(Key::PageDown) {
                                Some((true, shift))
                            } else if i.key_pressed(Key::PageUp) {
                                Some((false, shift))
                            } else {
                                None
                            }
                        })
                    {
                        let galley = &out.galley;
                        let row_h = galley.rows.first().map_or(16.0, |r| r.height());
                        let rows = crate::nav::page_rows(ui.clip_rect().height(), row_h)
                            .saturating_sub(1)
                            .max(1);
                        let (mut cur, mut h) = (r.primary, r.h_pos);
                        for _ in 0..rows {
                            (cur, h) = if down {
                                galley.cursor_down_one_row(&cur, h)
                            } else {
                                galley.cursor_up_one_row(&cur, h)
                            };
                        }
                        let mut range = CCursorRange::one(cur);
                        if shift {
                            range.secondary = r.secondary;
                        }
                        range.h_pos = h;
                        let mut state =
                            egui::text_edit::TextEditState::load(ui.ctx(), id).unwrap_or_default();
                        state.cursor.set_char_range(Some(range));
                        state.store(ui.ctx(), id);
                        let [a, b] = range.sorted_cursors();
                        self.sel = a.index.0..b.index.0;
                        // Keep the cursor where it was on screen.
                        let dy = galley.pos_from_cursor(cur).top()
                            - galley.pos_from_cursor(r.primary).top();
                        ui.scroll_with_delta(Vec2::new(0.0, -dy));
                    }
                });
        });
        if gutter > 0.0 {
            let color =
                crate::theme::mix(ui.visuals().text_edit_bg_color(), text_color, NUMBER_SHARE);
            let painter = ui.painter_at(area.with_max_x(text_area.left()));
            let x = text_area.left() - crate::panes::z(4.0);
            for (y, n) in numbers {
                painter.text(
                    egui::pos2(x, y),
                    Align2::RIGHT_CENTER,
                    n,
                    number_font.clone(),
                    color,
                );
            }
        }
        changed
    }

    /// Tell the text widget's undo history what happened outside it.
    fn push_undo(&mut self, ctx: &egui::Context, id: egui::Id) {
        let forget = std::mem::take(&mut self.forget_undo);
        let point = self.undo_point.take();
        if !forget && point.is_none() {
            return;
        }
        let mut state = egui::text_edit::TextEditState::load(ctx, id).unwrap_or_default();
        let mut undo = if forget {
            Default::default()
        } else {
            state.undoer()
        };
        if let Some((sel, text)) = point {
            let cursor = CCursorRange::two(CCursor::new(sel.start), CCursor::new(sel.end));
            undo.add_undo(&(cursor, text));
        }
        state.set_undoer(undo);
        state.store(ctx, id);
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
        self.mark_undo();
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
        let mut area = egui::ScrollArea::both()
            .id_salt(("hex-scroll", self.salt))
            .auto_shrink(false);
        if self.find.scroll
            && let Some(h) = self.find.current.and_then(|c| self.find.hits.get(c))
        {
            let row = (h.start / 16) as f32;
            let above = (ui.available_height() / 2.0 - hex_line_h()).max(0.0);
            area = area.vertical_scroll_offset((row * hex_line_h() - above).max(0.0));
        }
        self.hex_page = crate::nav::page_rows(ui.available_height(), hex_line_h());
        area.show_rows(ui, hex_line_h(), rows, |ui, range| {
            let width = cw * 77.0;
            let (rect, resp) = ui.allocate_exact_size(
                Vec2::new(width, hex_line_h() * range.len() as f32),
                Sense::click_and_drag(),
            );
            let right = secondary_press(ui);
            if (resp.clicked() || resp.drag_started()) && !right {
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
            if let Some(pos) = resp.interact_pointer_pos().filter(|_| !right) {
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
                self.focused = true;
                self.pane_focused = true;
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
            resp.context_menu(|ui| changed |= self.context_menu(ui));
            // Keys moved the cursor: bring its row into view. `rect` holds
            // the rows in `range`, so a row outside it is placed by offset.
            if std::mem::take(&mut self.hex_follow) {
                let row = (self.sel.start / 16) as f32 - range.start as f32;
                let y = rect.top() + row * hex_line_h();
                let r =
                    Rect::from_min_size(egui::pos2(rect.left(), y), Vec2::new(cw, hex_line_h()));
                ui.scroll_to_rect(r, None);
            }
            let painter = ui.painter_at(rect);
            let text_color = crate::text_color::editor(ui);
            let marker = crate::text_color::legible(ui.visuals(), MARKER);
            let weak = ui.visuals().weak_text_color();
            let sel_bg = ui.visuals().selection.bg_fill;
            let data = self.buf.bytes();
            let marks: Vec<_> = self
                .marks_in(range.start * 16..range.end * 16)
                .iter()
                .filter(|(m, _)| m.end > range.start * 16)
                .collect();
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
                    let mark = marks.iter().find(|(m, _)| m.contains(&i));
                    let hit = hit_at(&self.find.hits, i).then_some(HIT);
                    if let Some(fill) = hit.or(mark.map(|(_, c)| *c)) {
                        for x in [hx, ax] {
                            let w = if x == hx { cw * 2.0 } else { cw };
                            painter.rect_filled(
                                Rect::from_min_size(egui::pos2(x, y), Vec2::new(w, hex_line_h())),
                                0.0,
                                fill,
                            );
                        }
                    }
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
                            Rect::from_min_size(egui::pos2(hx, y), Vec2::new(cw * w, hex_line_h())),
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
                    let color = if special { marker } else { text_color };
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
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    let Some(to) =
                        hex_move(key, modifiers.alt, self.sel.start, last, self.hex_page)
                    else {
                        continue;
                    };
                    if matches!(key, Key::Home | Key::End) && !modifiers.alt {
                        self.edge = Some(key == Key::End);
                    }
                    self.sel = to..to;
                    self.low_nibble = false;
                    self.push_cursor = true;
                    self.hex_follow = true;
                }
                _ => {}
            }
        }
        changed
    }
}

/// Where a key moves the hex pane's cursor from byte `i` (`last` is the
/// last byte, `page` the rows of 16 in view): arrows by a byte or a row,
/// Page Up and Page Down by a screen, Home and End to the first and last
/// byte, and with Alt to the row's ends.
fn hex_move(key: Key, alt: bool, i: usize, last: usize, page: usize) -> Option<usize> {
    let i = i.min(last) as i64;
    let screen = 16 * page.saturating_sub(1).max(1) as i64;
    let row = i - i % 16;
    let to = match key {
        Key::ArrowLeft => i - 1,
        Key::ArrowRight => i + 1,
        Key::ArrowUp => i - 16,
        Key::ArrowDown => i + 16,
        Key::PageUp => i - screen,
        Key::PageDown => i + screen,
        Key::Home if alt => row,
        Key::End if alt => row + 15,
        Key::Home => 0,
        Key::End => last as i64,
        _ => return None,
    };
    Some(to.clamp(0, last as i64) as usize)
}

/// The character index at which each row of a galley starts.
fn row_starts(galley: &egui::Galley) -> Vec<usize> {
    let mut out = Vec::with_capacity(galley.rows.len());
    let mut at = 0;
    for row in &galley.rows {
        out.push(at);
        at += row.char_count_including_newline().0;
    }
    out
}

/// The rectangles (in galley coordinates) that cover the characters of
/// `r`, one per row it spans. `starts` is [`row_starts`].
fn range_rects(galley: &egui::Galley, starts: &[usize], r: Range<usize>) -> Vec<Rect> {
    let mut out = Vec::new();
    let first = starts.partition_point(|&s| s <= r.start).saturating_sub(1);
    for (row, &row_start) in galley.rows.iter().zip(starts).skip(first) {
        if row_start >= r.end {
            break;
        }
        let n = row.char_count_including_newline().0;
        let (a, b) = (r.start.max(row_start), r.end.min(row_start + n));
        if a >= b {
            continue;
        }
        let x0 = row.x_offset(CharIndex(a - row_start));
        let x1 = if b - row_start > row.glyphs.len() {
            row.size.x + 6.0
        } else {
            row.x_offset(CharIndex(b - row_start))
        };
        out.push(Rect::from_min_max(
            egui::pos2(row.pos.x + x0, row.min_y()),
            egui::pos2(row.pos.x + x1.max(x0 + 2.0), row.max_y()),
        ));
    }
    out
}

/// Whether byte `i` is inside one of the (sorted) hits.
fn hit_at(hits: &[Range<usize>], i: usize) -> bool {
    let k = hits.partition_point(|h| h.end <= i);
    hits.get(k).is_some_and(|h| h.contains(&i))
}

/// `b` without any `marker`, and how many were removed.
/// Width of the draggable line between the text and hex panes.
const SPLIT_HANDLE: f32 = 12.0;

/// The text pane's width beside the hex pane: the share `frac` of `full`
/// (default: what the hex pane's `hex_w` leaves), kept so both panes stay
/// at least 80 points wide.
fn split_width(full: f32, hex_w: f32, frac: Option<f32>) -> f32 {
    let w = match frac {
        Some(f) => f * full,
        None => full - hex_w - SPLIT_HANDLE,
    };
    let max = (full - SPLIT_HANDLE - 80.0).max(0.0);
    w.clamp(80.0_f32.min(max), max)
}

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

/// The secondary (right) button is pressed, held or released this frame:
/// the panes leave their selection alone, it is the context menu's.
fn secondary_press(ui: &egui::Ui) -> bool {
    ui.input(|i| {
        let b = egui::PointerButton::Secondary;
        i.pointer.button_pressed(b) || i.pointer.button_down(b) || i.pointer.button_released(b)
    })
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
    use super::{ByteEditor, SPLIT_HANDLE, split_width};

    #[test]
    fn the_split_between_text_and_hex_is_kept_inside_the_editor() {
        // Default: what the hex pane leaves.
        assert_eq!(
            split_width(1000.0, 600.0, None),
            1000.0 - 600.0 - SPLIT_HANDLE
        );
        assert_eq!(split_width(1000.0, 600.0, Some(0.3)), 300.0);
        // Neither pane narrower than 80 points.
        assert_eq!(split_width(1000.0, 600.0, Some(0.0)), 80.0);
        assert_eq!(
            split_width(1000.0, 600.0, Some(1.0)),
            1000.0 - SPLIT_HANDLE - 80.0
        );
        // A tiny editor does not panic.
        assert!(split_width(50.0, 30.0, Some(0.5)) >= 0.0);
    }

    #[test]
    fn copying_gives_the_text_and_not_the_marks_it_is_drawn_with() {
        let ctx = egui::Context::default();
        let mut e = ByteEditor::new("m", false);
        e.set("A: \u{e9}\r\nB: 2\r\n".as_bytes().to_vec());
        let mut copied = Vec::new();
        for events in [
            vec![],
            vec![egui::Event::Key {
                key: egui::Key::A,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::COMMAND,
            }],
            vec![egui::Event::Copy],
        ] {
            let input = egui::RawInput {
                events,
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                let id = ui.make_persistent_id(("raw-text", e.salt));
                ui.memory_mut(|m| m.request_focus(id));
                e.text_pane(ui);
            });
            out.textures_delta.clear();
            copied.extend(out.platform_output.commands);
        }
        // The second is for a paste with the middle button.
        let text = "A: \u{e9}\r\nB: 2\r\n".to_string();
        let copy = egui::OutputCommand::CopyText(text.clone());
        let settled = egui::OutputCommand::TextSelectionSettled(text);
        assert!(copied.contains(&copy), "{copied:?}");
        assert!(
            copied.iter().all(|c| *c == copy || *c == settled),
            "{copied:?}"
        );
    }

    /// One frame of the editor, with `keys` (and Shift or not) pressed.
    fn frame(ctx: &egui::Context, e: &mut ByteEditor, keys: &[(&str, bool)]) -> bool {
        // Let go again too, or the next press counts as a repeat.
        let both = keys.iter().flat_map(|k| [(k, true), (k, false)]);
        let events = both.map(|((key, shift), pressed)| egui::Event::Key {
            key: egui::Key::from_name(key).unwrap(),
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers {
                // As on Linux and Windows, where the text field deletes
                // with Ctrl+U and Ctrl+H.
                ctrl: true,
                command: true,
                shift: *shift,
                ..Default::default()
            },
        });
        run(ctx, e, events.collect())
    }

    fn run(ctx: &egui::Context, e: &mut ByteEditor, events: Vec<egui::Event>) -> bool {
        let input = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut changed = false;
        let mut out = ctx.run_ui(input, |ui| changed |= e.show(ui));
        out.textures_delta.clear();
        changed
    }

    /// Click in the text pane.
    fn click(ctx: &egui::Context, e: &mut ByteEditor) {
        let pos = egui::pos2(60.0, 60.0);
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(ctx, e, vec![]);
        run(ctx, e, vec![egui::Event::PointerMoved(pos)]);
        run(ctx, e, vec![button(true)]);
        run(ctx, e, vec![button(false)]);
        run(ctx, e, vec![]);
        assert!(e.pane_focused, "the click missed the text pane");
    }

    #[test]
    fn keys_convert_the_selection_and_delete_nothing() {
        let ctx = egui::Context::default();
        crate::keymap::set_active(&ctx, &crate::keymap::Keymap::default());
        let mut e = ByteEditor::new("m", false);
        e.set(b"x=<a b>&y=1".to_vec());
        click(&ctx, &mut e);
        // Nothing selected: said so, and the line is not deleted.
        for key in ["U", "H", "B"] {
            assert!(!frame(&ctx, &mut e, &[(key, false)]));
            assert_eq!(e.bytes(), b"x=<a b>&y=1", "{key}");
            assert!(e.convert_error.take().unwrap().contains("select"));
        }
        for (key, there) in [
            ("U", &b"x=%3Ca%20b%3E&y=1"[..]),
            ("H", b"x=&lt;a b&gt;&y=1"),
            ("B", b"x=PGEgYj4=&y=1"),
        ] {
            e.select(2..7);
            frame(&ctx, &mut e, &[]);
            assert!(frame(&ctx, &mut e, &[(key, false)]), "{key}");
            assert_eq!(e.bytes(), there, "{key}");
            // The result is selected, so Shift takes it back at once.
            assert!(frame(&ctx, &mut e, &[(key, true)]), "{key}");
            assert_eq!(e.bytes(), b"x=<a b>&y=1", "Shift+{key}");
        }
    }

    #[test]
    fn a_key_that_changes_nothing_says_so() {
        let ctx = egui::Context::default();
        crate::keymap::set_active(&ctx, &crate::keymap::Keymap::default());
        let mut e = ByteEditor::new("m", false);
        e.set(b"admin".to_vec());
        click(&ctx, &mut e);
        for (key, shift, says) in [
            ("U", false, "letters, digits"),
            ("U", true, "no %XX"),
            ("H", false, "only & < >"),
            ("H", true, "no entity"),
        ] {
            e.select(0..5);
            frame(&ctx, &mut e, &[]);
            assert!(!frame(&ctx, &mut e, &[(key, shift)]), "{key} {shift}");
            assert_eq!(e.bytes(), b"admin");
            let why = e.convert_error.take().expect("said nothing");
            assert!(why.contains(says), "{why}");
        }
    }

    #[test]
    fn keys_convert_nothing_in_a_read_only_message() {
        let ctx = egui::Context::default();
        crate::keymap::set_active(&ctx, &crate::keymap::Keymap::default());
        let mut e = ByteEditor::new("m", true);
        e.set(b"a b".to_vec());
        click(&ctx, &mut e);
        e.select(0..3);
        frame(&ctx, &mut e, &[]);
        assert!(!frame(&ctx, &mut e, &[("U", false)]));
        assert_eq!(e.bytes(), b"a b");
        assert!(e.convert_error.unwrap().contains("read-only"));
    }

    #[test]
    fn an_editor_without_the_focus_leaves_the_keys_alone() {
        let ctx = egui::Context::default();
        crate::keymap::set_active(&ctx, &crate::keymap::Keymap::default());
        let mut e = ByteEditor::new("m", false);
        e.set(b"a b".to_vec());
        frame(&ctx, &mut e, &[]);
        e.select(0..3);
        assert!(!frame(&ctx, &mut e, &[("U", false)]));
        assert_eq!(e.bytes(), b"a b");
        assert!(e.convert_error.is_none());
    }

    /// One frame of the text pane; the texts drawn, with where they are.
    fn text_frame(
        ctx: &egui::Context,
        e: &mut ByteEditor,
        time: f64,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        fn texts(s: &egui::Shape, out: &mut Vec<(String, egui::Pos2)>) {
            match s {
                egui::Shape::Text(t) => out.push((
                    t.galley.text().to_string(),
                    t.visual_bounding_rect().center(),
                )),
                egui::Shape::Vec(v) => v.iter().for_each(|s| texts(s, out)),
                _ => {}
            }
        }
        let input = egui::RawInput {
            events,
            time: Some(time),
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 900.0),
            )),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            e.text_pane(ui);
        });
        out.textures_delta.clear();
        let mut found = Vec::new();
        out.shapes.iter().for_each(|s| texts(&s.shape, &mut found));
        found
    }

    fn press(at: egui::Pos2, button: egui::PointerButton, pressed: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos: at,
            button,
            pressed,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn command(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        }
    }

    /// Right-click in the text, then click these menu items; the mouse
    /// stays where the last one was.
    fn pick(ctx: &egui::Context, e: &mut ByteEditor, t: &mut f64, items: &[&str]) {
        let mut step = |e: &mut ByteEditor, events| {
            *t += 0.05;
            text_frame(ctx, e, *t, events)
        };
        let at = egui::pos2(300.0, 300.0);
        step(e, vec![egui::Event::PointerMoved(at)]);
        step(e, vec![press(at, egui::PointerButton::Secondary, true)]);
        step(e, vec![press(at, egui::PointerButton::Secondary, false)]);
        for item in items {
            step(e, vec![]);
            let drawn = step(e, vec![]);
            let (_, at) = drawn
                .iter()
                .find(|(s, _)| s.starts_with(item))
                .unwrap_or_else(|| panic!("no {item} in {drawn:?}"));
            step(e, vec![egui::Event::PointerMoved(*at)]);
            step(e, vec![press(*at, egui::PointerButton::Primary, true)]);
            step(e, vec![press(*at, egui::PointerButton::Primary, false)]);
        }
        step(e, vec![]);
    }

    const FORM: &[u8] = b"POST /a HTTP/1.1\r\nHost: a.test\r\n\
        Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=1&b=2";

    #[test]
    fn undo_works_at_once_after_a_change_from_the_menu() {
        for items in [
            &["Change body encoding", "JSON"][..],
            &["Change request method"][..],
        ] {
            let ctx = egui::Context::default();
            let mut e = ByteEditor::new("m", false).with_method_change();
            e.set(FORM.to_vec());
            let mut t = 0.0;
            // Never clicked in the text: the pane did not have the keyboard.
            pick(&ctx, &mut e, &mut t, items);
            let changed = e.bytes().to_vec();
            assert_ne!(changed, FORM, "{items:?}");
            text_frame(&ctx, &mut e, t + 0.1, vec![command(egui::Key::Z)]);
            assert_eq!(e.bytes(), FORM, "{items:?}");
            text_frame(&ctx, &mut e, t + 0.2, vec![command(egui::Key::Y)]);
            assert_eq!(e.bytes(), changed, "{items:?}");
        }
    }

    #[test]
    fn a_converted_selection_stays_selected_and_undoes_in_one_step() {
        let ctx = egui::Context::default();
        let mut e = ByteEditor::new("m", false);
        e.set(b"x=a b;y".to_vec());
        e.select(2..5);
        let mut t = 0.0;
        pick(&ctx, &mut e, &mut t, &["Convert selection", "URL-encode"]);
        let encoded = e.selected().map(<[u8]>::to_vec);
        assert!(encoded.is_some_and(|b| b != b"a b"), "{:?}", e.selection());
        text_frame(&ctx, &mut e, t + 0.1, vec![command(egui::Key::Z)]);
        assert_eq!(e.bytes(), b"x=a b;y");
    }

    #[test]
    fn undo_never_brings_back_another_message() {
        let ctx = egui::Context::default();
        let mut e = ByteEditor::new("m", false);
        e.set(b"GET /one".to_vec());
        e.refocus = true;
        text_frame(&ctx, &mut e, 0.1, vec![]);
        e.set(b"GET /two".to_vec());
        text_frame(&ctx, &mut e, 0.2, vec![]);
        text_frame(&ctx, &mut e, 0.3, vec![command(egui::Key::Z)]);
        assert_eq!(e.bytes(), b"GET /two");
        // Revert is the same message: the edits come back.
        e.replace(5..8, b"2");
        text_frame(&ctx, &mut e, 0.4, vec![]);
        e.revert();
        text_frame(&ctx, &mut e, 0.5, vec![]);
        assert_eq!(e.bytes(), b"GET /two");
        text_frame(&ctx, &mut e, 0.6, vec![command(egui::Key::Z)]);
        assert_eq!(e.bytes(), b"GET /2");
    }

    fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    #[test]
    fn lines_are_numbered_once_and_only_when_asked() {
        let ctx = egui::Context::default();
        let mut e = ByteEditor::new("m", true);
        // The third line wraps over several rows.
        let long = "word ".repeat(200);
        e.set(format!("GET / HTTP/1.1\r\nHost: a\r\n{long}\r\nlast").into_bytes());
        let numbers = |e: &mut ByteEditor, t: f64| -> Vec<(String, egui::Pos2)> {
            text_frame(&ctx, e, t, vec![])
                .into_iter()
                .filter(|(t, _)| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .collect()
        };
        assert!(numbers(&mut e, 0.1).is_empty());
        super::set_line_numbers(&ctx, true);
        let shown = numbers(&mut e, 0.2);
        let texts: Vec<&str> = shown.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(texts, ["1", "2", "3", "4"]);
        // The line after the wrapped one is further down than one row.
        let gap = |i: usize| shown[i + 1].1.y - shown[i].1.y;
        assert!(gap(2) > 2.0 * gap(0), "{shown:?}");
        // A later part of a large body: its line numbers are not known.
        e.mid_message = true;
        assert!(numbers(&mut e, 0.3).is_empty());
    }

    #[test]
    fn home_and_end_go_to_the_ends_of_the_message() {
        use egui::{Key, Modifiers};
        for read_only in [true, false] {
            let ctx = egui::Context::default();
            ctx.all_styles_mut(crate::panes::steady_scrolling);
            super::set_line_numbers(&ctx, true);
            let mut e = ByteEditor::new("m", read_only);
            let text = (1..=300).fold(String::new(), |s, i| format!("{s}line {i}\r\n"));
            e.set(text.clone().into_bytes());
            let len = text.len();
            let at = egui::pos2(200.0, 100.0);
            text_frame(&ctx, &mut e, 0.1, vec![egui::Event::PointerMoved(at)]);
            let mut t = 0.2;
            let mut events = |e: &mut ByteEditor, evs: Vec<egui::Event>| {
                let mut last = Vec::new();
                for evs in [evs, vec![], vec![]] {
                    t += 0.05;
                    last = text_frame(&ctx, e, t, evs);
                }
                last.into_iter().any(|(s, _)| s == "300")
            };
            let left = egui::PointerButton::Primary;
            events(&mut e, vec![press(at, left, true)]);
            assert!(!events(&mut e, vec![press(at, left, false)]));
            let clicked = e.sel.start;
            assert!(clicked > 0 && clicked < len);

            // Alt keeps the ends of the line.
            events(&mut e, vec![key(Key::Home, Modifiers::ALT)]);
            assert!(e.sel.start > 0 && text[..e.sel.start].ends_with("\n"));
            assert_eq!(e.take_edge(), None);
            // Shift selects from where the cursor was.
            let from = e.sel.start;
            assert!(events(&mut e, vec![key(Key::End, Modifiers::SHIFT)]));
            assert_eq!(e.sel, from..len);
            assert_eq!(e.take_edge(), None);

            // The number of the last line says the end is in view.
            assert!(!events(&mut e, vec![key(Key::Home, Modifiers::NONE)]));
            assert_eq!((e.sel.clone(), e.take_edge()), (0..0, Some(false)));
            assert!(events(&mut e, vec![key(Key::End, Modifiers::NONE)]));
            assert_eq!((e.sel.clone(), e.take_edge()), (len..len, Some(true)));

            e.go_to_edge(false);
            assert!(!events(&mut e, vec![]));
            assert_eq!(e.sel, 0..0);
        }
    }

    #[test]
    fn typing_is_url_encoded_only_while_the_switch_is_on() {
        let ctx = egui::Context::default();
        let mut e = ByteEditor::new("m", false)
            .with_url_typing()
            .with_section_signs();
        e.set(Vec::new());
        let type_in = |e: &mut ByteEditor, event: egui::Event| {
            for events in [vec![], vec![event]] {
                let input = egui::RawInput {
                    events,
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| {
                    let id = ui.make_persistent_id(("raw-text", e.salt));
                    ui.memory_mut(|m| m.request_focus(id));
                    e.text_pane(ui);
                });
                out.textures_delta.clear();
            }
        };
        let text = |t: &str| egui::Event::Text(t.into());
        type_in(&mut e, text("a &"));
        assert_eq!(e.bytes(), b"a &");
        e.set(Vec::new());
        e.url_typing = Some(true);
        type_in(&mut e, text("a &\u{e9}\u{a7}"));
        assert_eq!(e.bytes(), "a%20%26%C3%A9\u{a7}".as_bytes());
    }

    #[test]
    fn a_click_in_the_menu_is_handed_over_once() {
        let mut e = ByteEditor::new("m", false).with_rules();
        e.rule = Some(1..2);
        assert_eq!(e.take_rule(), Some(1..2));
        assert_eq!(e.take_rule(), None);
        assert!(!e.is_read_only() && ByteEditor::new("r", true).is_read_only());
    }

    #[test]
    fn change_request_method_is_offered_to_editors_that_ask() {
        assert!(
            ByteEditor::new("m", false)
                .with_method_change()
                .method_change
        );
        assert!(!ByteEditor::new("m2", false).method_change);
    }

    #[test]
    fn runs_are_cut_by_syntax_spans() {
        use super::split_run;
        use crate::syntax::Tok;
        let spans = vec![(2..5, Tok::Keyword), (7..12, Tok::String)];
        let mut next = 0;
        // Run "ab" at 0, run "cdefghij" at 2 (spans cross into "klm").
        assert_eq!(split_run("ab", 0, &spans, &mut next), vec![("ab", None)]);
        assert_eq!(
            split_run("cdefghij", 2, &spans, &mut next),
            vec![
                ("cde", Some(Tok::Keyword)),
                ("fg", None),
                ("hij", Some(Tok::String))
            ]
        );
        assert_eq!(
            split_run("klm", 10, &spans, &mut next),
            vec![("kl", Some(Tok::String)), ("m", None)]
        );
        assert_eq!(split_run("z", 13, &spans, &mut next), vec![("z", None)]);
    }

    #[test]
    fn hex_keys_move_by_byte_row_screen_and_to_the_ends() {
        use super::hex_move;
        use egui::Key;
        // 100 bytes (last 99), 5 rows in view: a screen is 4 rows.
        let m = |k, c, i| hex_move(k, c, i, 99, 5);
        assert_eq!(m(Key::ArrowRight, false, 10), Some(11));
        assert_eq!(m(Key::ArrowUp, false, 20), Some(4));
        assert_eq!(m(Key::ArrowUp, false, 3), Some(0));
        assert_eq!(m(Key::PageDown, false, 3), Some(67));
        assert_eq!(m(Key::PageDown, false, 50), Some(99));
        assert_eq!(m(Key::PageUp, false, 70), Some(6));
        assert_eq!(m(Key::Home, false, 37), Some(0));
        assert_eq!(m(Key::End, false, 37), Some(99));
        assert_eq!(m(Key::Home, true, 37), Some(32));
        assert_eq!(m(Key::End, true, 37), Some(47));
        assert_eq!(m(Key::End, true, 97), Some(99));
        assert_eq!(m(Key::A, false, 37), None);
    }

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
    fn find_selects_hits_in_order_and_follows_new_bytes() {
        let mut e = ByteEditor::new("t", true);
        e.set(b"Token: a\r\n\r\ntoken=b&TOKEN=c".to_vec());
        e.set_search(&Search {
            text: "token".into(),
            ..Default::default()
        });
        e.refresh_hits();
        assert_eq!(e.find.status(), (3, Some(0)));
        assert_eq!(e.selection(), 0..5);
        e.step_hit(true);
        assert_eq!(e.selection(), 12..17);
        e.step_hit(true);
        e.step_hit(true);
        assert_eq!(e.find.status(), (3, Some(0)), "wraps around");
        e.step_hit(false);
        assert_eq!(e.selection(), 20..25);
        // New bytes: the hits follow and the first one is selected again.
        e.set(b"no match here, but a token".to_vec());
        e.refresh_hits();
        assert_eq!(e.find.status(), (1, Some(0)));
        assert_eq!(e.selection(), 21..26);
        // Closed: no hits are kept or drawn.
        e.find.open = false;
        e.refresh_hits();
        assert_eq!(e.find.status(), (0, None));
        assert!(hit_at(&[2..4, 8..9], 3) && !hit_at(&[2..4, 8..9], 4) && hit_at(&[2..4, 8..9], 8));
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
        let now = e.bytes().to_vec();
        e.set_saved(&now);
        assert!(!e.is_modified());
        // Another version of the message is an edit of what was saved, so
        // that a send does not take the saved one for it.
        e.load(b"HEAD / HTTP/1.1\r\n\r\n".to_vec());
        assert!(e.is_modified());
        e.load(now);
        assert!(!e.is_modified());
        assert_eq!(hex_string(b"\r\n\x00"), "0d 0a 00");
    }
}
