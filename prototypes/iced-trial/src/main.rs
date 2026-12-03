//! iced prototype: the two hardest OxyTalon views over synthetic data.
//!
//! `iced-trial [--view history|editor] [--bench]`

use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::advanced::text::highlighter::Format;
use iced::futures::channel::oneshot;
use iced::widget::canvas::{self, Canvas, Frame, Geometry, Path};
use iced::widget::text::{Span, Wrapping};
use iced::widget::text_editor::{Content, Cursor, Position};
use iced::widget::{
    Id, button, column, container, mouse_area, operation, rich_text, row, rule, scrollable, space,
    text, text_editor, text_input,
};
use iced::{
    Color, Element, Event, Fill, Font, Length, Point, Rectangle, Renderer, Subscription, Task,
    Theme, event, keyboard, mouse, window,
};
use trial_data::diff::{DiffRow, Kind};
use trial_data::rows::{Column, Page, PageCache, Query, RowSource, SyntheticSource};
use trial_data::{bytes, diff, samples, stats};

const ROW_H: f32 = 24.0;
const MARKER: Color = Color::from_rgb(1.0, 0.59, 0.24);
/// cosmic-text's fallback does not reach a font with control pictures, and a
/// missing glyph is drawn as nothing; name a font that has them.
const SYMBOLS: Font = Font::with_name("Symbola");
const TABLE: &str = "history-table";
const HEX_CW: f32 = 8.0;
const HEX_LH: f32 = 18.0;

fn main() -> iced::Result {
    let args: Vec<String> = std::env::args().collect();
    let editor = args
        .windows(2)
        .any(|w| w[0] == "--view" && w[1] == "editor");
    let bench = args.iter().any(|a| a == "--bench");
    let typing = args.iter().any(|a| a == "--bench-editor");
    iced::application(
        move || App::new(editor || typing, bench, typing),
        App::update,
        App::view,
    )
    .title("OxyTalon iced trial")
    .subscription(App::subscription)
    .theme(|_: &App| Theme::Dark)
    .settings(iced::Settings {
        default_text_size: 14.into(),
        ..Default::default()
    })
    .window_size((1400.0, 860.0))
    .run()
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum View {
    History,
    Editor,
}

#[derive(Debug, Clone)]
enum Message {
    Tab(View),
    // History table.
    Filter(String),
    ApplyFilter,
    Sort(Column),
    ResizeStart(usize),
    PointerMoved(Point),
    PointerReleased,
    Scrolled(scrollable::Viewport),
    Select(u64),
    PageLoaded(u64, u64, Page),
    Frame(Instant),
    // Raw editor.
    Sample(usize),
    Edit(text_editor::Action),
    WriteBytes,
    HexPress(usize),
    HexDrag(usize),
    HexKey(HexKey),
    HexScrolled(scrollable::Viewport),
}

#[derive(Debug, Clone, Copy)]
enum HexKey {
    Digit(u8),
    Move(i64),
}

struct App {
    view: View,
    source: Arc<dyn RowSource>,
    cache: PageCache,
    filter: String,
    widths: [f32; 8],
    resizing: Option<(usize, f32, f32)>,
    pointer: Point,
    selected: Option<u64>,
    scroll_y: f32,
    viewport_h: f32,
    bench: Option<stats::FrameLog>,
    typing: Option<stats::FrameLog>,
    /// Whether the last view had data for every visible row.
    drawn_complete: std::cell::Cell<bool>,
    sample: usize,
    bytes: Vec<u8>,
    content: Content,
    sel: Range<usize>,
    hex_anchor: usize,
    /// First visible hex row and rows in view.
    hex_view: (usize, usize),
    low_nibble: bool,
    diff: Vec<DiffRow>,
    status: String,
}

impl App {
    fn new(editor: bool, bench: bool, typing: bool) -> (Self, Task<Message>) {
        let mut app = App {
            view: if editor { View::Editor } else { View::History },
            source: Arc::new(SyntheticSource::new(1_000_000, Duration::from_millis(4))),
            cache: PageCache::new(100, 64),
            filter: String::new(),
            widths: Column::ALL.map(Column::width),
            resizing: None,
            pointer: Point::ORIGIN,
            selected: None,
            scroll_y: 0.0,
            viewport_h: 800.0,
            bench: bench.then(|| stats::FrameLog::new("iced")),
            typing: typing.then(|| stats::FrameLog::new("iced-typing")),
            drawn_complete: Default::default(),
            sample: 0,
            bytes: Vec::new(),
            content: Content::new(),
            sel: 0..0,
            hex_anchor: 0,
            hex_view: (0, 60),
            low_nibble: false,
            diff: diff::diff(samples::RESPONSE_A, samples::RESPONSE_B),
            status: String::new(),
        };
        app.load_sample(1);
        if typing {
            app.bytes = samples::large_request(256);
            app.content = Content::with_text(&bytes::encode(&app.bytes));
        }
        let task = app.request();
        (app, task)
    }

    fn load_sample(&mut self, i: usize) {
        self.sample = i;
        self.bytes = samples::REQUESTS[i].bytes.to_vec();
        self.content = Content::with_text(&bytes::encode(&self.bytes));
        self.select_in_editor(0..0);
    }

    fn visible_rows(&self) -> Range<u64> {
        let first = (self.scroll_y / ROW_H).max(0.0) as u64;
        first..first + (self.viewport_h / ROW_H).ceil() as u64 + 1
    }

    /// Fetch missing pages for the visible rows on background threads.
    fn request(&mut self) -> Task<Message> {
        let wanted = self.cache.wanted(self.visible_rows());
        Task::batch(wanted.into_iter().map(|(page, offset)| {
            let (src, query, generation, size) = (
                self.source.clone(),
                self.cache.query.clone(),
                self.cache.generation,
                self.cache.page_size,
            );
            let (tx, rx) = oneshot::channel();
            std::thread::spawn(move || {
                let _ = tx.send(src.fetch(&query, offset, size));
            });
            Task::perform(rx, move |p| {
                Message::PageLoaded(generation, page, p.expect("fetch thread"))
            })
        }))
    }

    fn set_query(&mut self, sort: Column, descending: bool) -> Task<Message> {
        self.cache.set_query(Query {
            filter: self.filter.clone(),
            sort,
            descending,
        });
        self.request()
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tab(v) => self.view = v,
            Message::Filter(f) => self.filter = f,
            Message::ApplyFilter => {
                let q = self.cache.query.clone();
                return self.set_query(q.sort, q.descending);
            }
            Message::Sort(col) => {
                let q = &self.cache.query;
                let desc = q.sort == col && !q.descending;
                return self.set_query(col, desc);
            }
            Message::ResizeStart(i) => self.resizing = Some((i, self.pointer.x, self.widths[i])),
            Message::PointerMoved(p) => {
                self.pointer = p;
                if let Some((i, x0, w0)) = self.resizing {
                    self.widths[i] = (w0 + p.x - x0).max(30.0);
                }
            }
            Message::PointerReleased => self.resizing = None,
            Message::Scrolled(v) => {
                self.scroll_y = v.absolute_offset().y;
                self.viewport_h = v.bounds().height;
                return self.request();
            }
            Message::Select(id) => self.selected = Some(id),
            Message::PageLoaded(generation, page, p) => {
                self.cache.insert(generation, page, p);
                return self.request();
            }
            Message::Frame(now) if self.typing.is_some() => return self.typing_frame(now),
            Message::Frame(now) => return self.bench_frame(now),
            Message::Sample(i) => self.load_sample(i),
            Message::Edit(action) => {
                let edit = action.is_edit();
                self.content.perform(action);
                if edit {
                    let text = self.content.text();
                    self.bytes = bytes::decode(&text);
                    let canonical = bytes::encode(&self.bytes);
                    if canonical != text {
                        // A pasted or typed character became one or more bytes.
                        let at = bytes::byte_offset(
                            &text,
                            char_index(&text, self.content.cursor().position),
                        );
                        self.content = Content::with_text(&canonical);
                        self.select_in_editor(at..at);
                    }
                }
                let text = bytes::encode(&self.bytes);
                let c = self.content.cursor();
                let a = char_index(&text, c.position);
                let b = c.selection.map_or(a, |s| char_index(&text, s));
                self.sel = a.min(b)..a.max(b);
            }
            Message::WriteBytes => {
                let dir = std::env::var("TRIAL_OUT").unwrap_or_else(|_| "/tmp".into());
                let path = format!("{dir}/iced-edited.bin");
                self.status = match std::fs::write(&path, &self.bytes) {
                    Ok(()) => format!("wrote {path}"),
                    Err(e) => e.to_string(),
                };
            }
            Message::HexScrolled(v) => {
                let first = (v.absolute_offset().y / HEX_LH) as usize;
                self.hex_view = (first, (v.bounds().height / HEX_LH).ceil() as usize + 1);
            }
            Message::HexPress(i) => {
                self.hex_anchor = i;
                self.low_nibble = false;
                self.select_in_editor(i..i);
            }
            Message::HexDrag(i) => {
                let a = self.hex_anchor;
                self.select_in_editor(a.min(i)..a.max(i) + 1);
            }
            Message::HexKey(key) => {
                let last = self.bytes.len().saturating_sub(1);
                let i = self.sel.start.min(last);
                match key {
                    HexKey::Digit(d) => {
                        let Some(b) = self.bytes.get_mut(i) else {
                            return Task::none();
                        };
                        *b = if self.low_nibble {
                            (*b & 0xf0) | d
                        } else {
                            (d << 4) | (*b & 0x0f)
                        };
                        let next = if self.low_nibble {
                            (i + 1).min(last)
                        } else {
                            i
                        };
                        self.low_nibble = !self.low_nibble;
                        self.content = Content::with_text(&bytes::encode(&self.bytes));
                        self.select_in_editor(next..next);
                    }
                    HexKey::Move(d) => {
                        let to = (i as i64 + d).clamp(0, last as i64) as usize;
                        self.low_nibble = false;
                        self.select_in_editor(to..to);
                    }
                }
            }
        }
        Task::none()
    }

    /// Mirror a byte range into the text editor's cursor and selection.
    fn select_in_editor(&mut self, r: Range<usize>) {
        let text = bytes::encode(&self.bytes);
        let end = position(&text, r.end);
        let selection = (r.start != r.end).then(|| position(&text, r.start));
        self.content.move_to(Cursor {
            position: end,
            selection,
        });
        self.sel = r;
    }

    fn mirrored_selection(&self) -> Option<(Position, Position)> {
        let text = bytes::encode(&self.bytes);
        let end = self.sel.end.max(self.sel.start + 1).min(self.bytes.len());
        (end > self.sel.start).then(|| (position(&text, self.sel.start), position(&text, end)))
    }

    fn typing_frame(&mut self, now: Instant) -> Task<Message> {
        let Some(log) = &mut self.typing else {
            return Task::none();
        };
        match stats::bench_typing(log.elapsed()) {
            Some(phase) => {
                log.frame(now, phase, true);
                if phase == "typing" {
                    // One keystroke, through the same path as a real edit.
                    let text = bytes::encode(&self.bytes);
                    let at = position(&text, stats::TYPING_AT);
                    self.content.move_to(Cursor {
                        position: at,
                        selection: None,
                    });
                    let key = text_editor::Action::Edit(text_editor::Edit::Insert('x'));
                    return self.update(Message::Edit(key));
                }
                Task::none()
            }
            None => {
                println!("{} bytes in the editor\n{}", self.bytes.len(), log.finish());
                self.typing = None;
                iced::exit()
            }
        }
    }

    fn bench_frame(&mut self, now: Instant) -> Task<Message> {
        let total_px = ROW_H * self.cache.total.unwrap_or(0) as f32;
        let complete = self.drawn_complete.get();
        let Some(log) = &mut self.bench else {
            return Task::none();
        };
        match stats::bench_offset(log.elapsed(), total_px) {
            Some((offset, phase)) => {
                log.frame(now, phase, complete);
                if let Some(w) = stats::bench_width(log.elapsed()) {
                    return window::latest()
                        .and_then(move |id| window::resize(id, iced::Size::new(w, 860.0)));
                }
                if offset.is_nan() {
                    return Task::none();
                }
                self.scroll_y = offset;
                let fetch = self.request();
                Task::batch([
                    operation::scroll_to(TABLE, scrollable::AbsoluteOffset { x: 0.0, y: offset }),
                    fetch,
                ])
            }
            None => {
                println!("{}", log.finish());
                self.bench = None;
                iced::exit()
            }
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        let pointer = event::listen_with(|e, _, _| match e {
            Event::Mouse(mouse::Event::CursorMoved { position }) => {
                Some(Message::PointerMoved(position))
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                Some(Message::PointerReleased)
            }
            _ => None,
        });
        if self.bench.is_some() || self.typing.is_some() {
            Subscription::batch([pointer, window::frames().map(Message::Frame)])
        } else {
            pointer
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let tab = |label, v| {
            button(text(label).size(14))
                .on_press(Message::Tab(v))
                .style(if self.view == v {
                    button::primary
                } else {
                    button::text
                })
        };
        let body = match self.view {
            View::History => self.history(),
            View::Editor => self.editor(),
        };
        column![
            row![
                tab("History", View::History),
                tab("Raw editor · hex · diff", View::Editor)
            ]
            .spacing(4),
            body
        ]
        .spacing(6)
        .padding(8)
        .into()
    }

    fn history(&self) -> Element<'_, Message> {
        let q = &self.cache.query;
        let mut info = vec![
            text(match self.cache.total {
                Some(t) => format!("{t} flows"),
                None => "loading…".into(),
            })
            .into(),
            text(format!("{} pages cached", self.cache.loaded_pages())).into(),
        ];
        if let Some(id) = self.selected {
            info.push(text(format!("selected #{id}")).into());
        }
        let toolbar = row![
            text("Filter"),
            text_input("host, path, method, status, origin ⏎", &self.filter)
                .on_input(Message::Filter)
                .on_submit(Message::ApplyFilter) // each query is a full scan on the daemon
                .width(260),
            row(info).spacing(16)
        ]
        .spacing(10)
        .align_y(iced::Center);

        let header = row(Column::ALL.into_iter().enumerate().map(|(i, col)| {
            let arrow = if q.sort == col {
                if q.descending { " ▼" } else { " ▲" }
            } else {
                ""
            };
            let title = button(
                text(format!("{}{arrow}", col.title()))
                    .size(13)
                    .wrapping(Wrapping::None),
            )
            .on_press(Message::Sort(col))
            .style(button::text)
            .clip(true)
            .width(self.widths[i] - 6.0);
            let handle = mouse_area(
                container(rule::vertical(1))
                    .width(6)
                    .height(ROW_H)
                    .center_x(6),
            )
            .on_press(Message::ResizeStart(i))
            .interaction(mouse::Interaction::ResizingHorizontally);
            row![title, handle].into()
        }));

        // Virtual scrolling: spacers above and below the visible rows.
        let total = self.cache.total.unwrap_or(0);
        let visible = self.visible_rows();
        let (first, last) = (visible.start.min(total), visible.end.min(total));
        self.drawn_complete.set(self.cache.complete(first..last));
        let rows = (first..last).map(|i| self.table_row(i));
        let content = column![space().height(first as f32 * ROW_H)]
            .extend(rows)
            .push(space().height((total - last) as f32 * ROW_H));
        let table = scrollable(content.width(Fill))
            .id(Id::new(TABLE))
            .on_scroll(Message::Scrolled)
            .height(Fill);
        column![
            toolbar,
            container(header).style(container::rounded_box),
            table
        ]
        .spacing(6)
        .into()
    }

    fn table_row(&self, i: u64) -> Element<'_, Message> {
        let mono = |s: String, c: Option<Color>, w: f32| {
            container(
                text(s)
                    .font(Font::MONOSPACE)
                    .size(13)
                    .color_maybe(c)
                    .wrapping(Wrapping::None),
            )
            .width(w)
            .clip(true)
            .padding([0, 6])
        };
        let Some(r) = self.cache.row(i) else {
            return container(text("…").size(13)).height(ROW_H).into();
        };
        let cells = Column::ALL.into_iter().enumerate().map(|(c, col)| {
            let color = match (col, r.status / 100) {
                (Column::Status, 2) => Some(Color::from_rgb8(90, 190, 110)),
                (Column::Status, 3) => Some(Color::from_rgb8(110, 160, 230)),
                (Column::Status, 4) => Some(Color::from_rgb8(230, 170, 60)),
                (Column::Status, 5) => Some(Color::from_rgb8(235, 90, 80)),
                _ => None,
            };
            mono(r.cell(col), color, self.widths[c]).into()
        });
        let selected = Some(r.id) == self.selected;
        let odd = i % 2 == 1;
        button(row(cells).height(ROW_H).align_y(iced::Center))
            .on_press(Message::Select(r.id))
            .padding(0)
            .width(Fill)
            .style(move |theme: &Theme, status| {
                let p = theme.extended_palette();
                let bg = match status {
                    _ if selected => Some(p.primary.weak.color),
                    button::Status::Hovered => Some(p.background.weak.color),
                    _ if odd => Some(p.background.weakest.color),
                    _ => None,
                };
                button::Style {
                    background: bg.map(Into::into),
                    text_color: p.background.base.text,
                    ..Default::default()
                }
            })
            .into()
    }

    fn editor(&self) -> Element<'_, Message> {
        let picker = row(samples::REQUESTS.iter().enumerate().map(|(i, s)| {
            button(text(s.name).size(13))
                .on_press(Message::Sample(i))
                .style(if self.sample == i {
                    button::primary
                } else {
                    button::text
                })
                .into()
        }))
        .spacing(4);
        let same = self.bytes == samples::REQUESTS[self.sample].bytes;
        let status = format!(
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
        );
        let toolbar = row![
            text("Request"),
            picker,
            button(text("Write bytes").size(13)).on_press(Message::WriteBytes),
            text(status).size(13)
        ]
        .spacing(10)
        .align_y(iced::Center);

        let editor = text_editor(&self.content)
            .on_action(Message::Edit)
            .font(Font::MONOSPACE)
            .size(13)
            .wrapping(Wrapping::None)
            .height(Fill)
            .key_binding(|kp| {
                // Tab is not bound by default; a raw editor must insert it.
                let focused = matches!(kp.status, text_editor::Status::Focused { .. });
                if focused && kp.key == keyboard::Key::Named(keyboard::key::Named::Tab) {
                    Some(text_editor::Binding::Insert('\t'))
                } else {
                    text_editor::Binding::from_key_press(kp)
                }
            })
            .highlight_with::<Markers>(self.mirrored_selection(), |mark, _| match mark {
                Mark::Marker => Format {
                    color: Some(MARKER),
                    font: Some(SYMBOLS),
                },
                Mark::Selected => Format {
                    color: Some(Color::from_rgb8(90, 200, 255)),
                    font: None,
                },
            });
        let hex_rows = self.bytes.len().div_ceil(16).max(1);
        let hex = scrollable(
            Canvas::new(HexView {
                bytes: &self.bytes,
                sel: self.sel.clone(),
                // Only the rows in view are drawn.
                rows: self.hex_view.0..self.hex_view.0 + self.hex_view.1 + 1,
            })
            .width(HEX_CW * 78.0)
            .height(HEX_LH * hex_rows as f32),
        )
        .on_scroll(Message::HexScrolled)
        .height(Fill);
        let top = row![
            container(editor).width(Length::FillPortion(1)),
            container(hex).width(Length::FillPortion(1))
        ]
        .spacing(10)
        .height(Length::FillPortion(55));

        let diff_rows = self.diff.iter().map(|d| {
            let (lbg, rbg) = match d.kind {
                Kind::Same => (None, None),
                Kind::Changed => (
                    Some(Color::from_rgba8(200, 60, 60, 0.2)),
                    Some(Color::from_rgba8(60, 180, 80, 0.2)),
                ),
                Kind::Removed => (Some(Color::from_rgba8(200, 60, 60, 0.28)), None),
                Kind::Added => (None, Some(Color::from_rgba8(60, 180, 80, 0.28))),
            };
            let half = |t: &Option<String>, hl: &Option<Range<usize>>, bg: Option<Color>| {
                let spans = t
                    .as_ref()
                    .map(|t| line_spans(t, hl.clone().unwrap_or(0..0)))
                    .unwrap_or_default();
                container(
                    rich_text(spans)
                        .font(Font::MONOSPACE)
                        .size(13)
                        .wrapping(Wrapping::None),
                )
                .width(Fill)
                .height(ROW_H - 4.0)
                .clip(true)
                .padding([0, 4])
                .style(move |_| container::background(bg.unwrap_or(Color::TRANSPARENT)))
            };
            row![
                half(&d.left, &d.left_hl, lbg),
                half(&d.right, &d.right_hl, rbg)
            ]
            .spacing(8)
            .into()
        });
        let diff = scrollable(column(diff_rows).spacing(2)).height(Length::FillPortion(45));
        column![
            toolbar,
            top,
            rule::horizontal(1),
            text("Response diff: user A (left) vs user B (right)").size(13),
            diff
        ]
        .spacing(6)
        .into()
    }
}

fn line_spans<'a>(t: &str, hl: Range<usize>) -> Vec<Span<'a, (), Font>> {
    // One span per run of (is marker, is highlighted) characters.
    let mut spans = Vec::new();
    let mut run = String::new();
    let mut key = None;
    let push =
        |spans: &mut Vec<Span<'a, (), Font>>, run: &mut String, (marker, lit): (bool, bool)| {
            let mut span = Span::new(std::mem::take(run));
            if marker {
                span = span.font(SYMBOLS).color(MARKER);
            }
            if lit {
                span = span.background(Color::from_rgba8(255, 200, 0, 0.35));
            }
            spans.push(span);
        };
    for (i, c) in t.chars().enumerate() {
        let k = (bytes::is_marker(c), hl.contains(&i));
        if key.is_some_and(|old| old != k) {
            push(&mut spans, &mut run, key.unwrap());
        }
        key = Some(k);
        run.push(c);
    }
    if let Some(k) = key {
        push(&mut spans, &mut run, k);
    }
    spans
}

/// Character index (= byte offset, one char per byte) of an editor position,
/// whose column is a UTF-8 byte index within the line.
fn char_index(text: &str, p: Position) -> usize {
    let mut idx = 0;
    for (n, line) in text.split('\n').enumerate() {
        if n == p.line {
            return idx + line[..p.column.min(line.len())].chars().count();
        }
        idx += line.chars().count() + 1;
    }
    idx.saturating_sub(1)
}

fn position(text: &str, char_idx: usize) -> Position {
    let mut rest = char_idx;
    for (n, line) in text.split('\n').enumerate() {
        let len = line.chars().count();
        if rest <= len {
            let column = line.char_indices().nth(rest).map_or(line.len(), |(b, _)| b);
            return Position { line: n, column };
        }
        rest -= len + 1;
    }
    Position { line: 0, column: 0 }
}

/// Colours the byte markers in the editor, and the hex view's selection:
/// the editor hides its own selection while unfocused and has no paint hook,
/// so the highlighter (text colour only) is the one way to mirror it.
struct Markers {
    line: usize,
    sel: Option<(Position, Position)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Mark {
    Marker,
    Selected,
}

impl text::Highlighter for Markers {
    type Settings = Option<(Position, Position)>;
    type Highlight = Mark;
    type Iterator<'a> = std::vec::IntoIter<(Range<usize>, Mark)>;

    fn new(sel: &Self::Settings) -> Self {
        Markers { line: 0, sel: *sel }
    }
    fn update(&mut self, sel: &Self::Settings) {
        self.sel = *sel;
        self.line = 0;
    }
    fn change_line(&mut self, line: usize) {
        self.line = line;
    }
    fn highlight_line(&mut self, line: &str) -> Self::Iterator<'_> {
        let n = self.line;
        self.line += 1;
        let sel = self.sel.and_then(|(a, b)| {
            (a.line <= n && n <= b.line).then(|| {
                let start = if a.line == n { a.column } else { 0 };
                let end = if b.line == n { b.column } else { line.len() };
                start..end
            })
        });
        let mut out = Vec::new();
        for (i, c) in line.char_indices() {
            let mark = if sel.as_ref().is_some_and(|r| r.contains(&i)) {
                Mark::Selected
            } else if bytes::is_marker(c) {
                Mark::Marker
            } else {
                continue;
            };
            out.push((i..i + c.len_utf8(), mark));
        }
        out.into_iter()
    }
    fn current_line(&self) -> usize {
        self.line
    }
}

/// Hex view drawn on a canvas: click or drag to select, type hex digits to
/// overwrite, arrows to move.
struct HexView<'a> {
    bytes: &'a [u8],
    sel: Range<usize>,
    rows: Range<usize>,
}

#[derive(Default)]
struct HexState {
    focused: bool,
    dragging: bool,
}

impl HexView<'_> {
    fn hit(&self, p: Point) -> usize {
        let row = (p.y / HEX_LH) as usize;
        let col = p.x / HEX_CW;
        let i = if col >= 60.0 {
            (col - 60.0) as usize
        } else {
            ((col - 10.0).max(0.0) / 3.0) as usize
        };
        (row * 16 + i.min(15)).min(self.bytes.len().saturating_sub(1))
    }
}

impl canvas::Program<Message> for HexView<'_> {
    type State = HexState;

    fn update(
        &self,
        state: &mut HexState,
        event: &Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<canvas::Action<Message>> {
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                state.focused = cursor.is_over(bounds);
                let p = cursor.position_in(bounds)?;
                state.dragging = true;
                Some(canvas::Action::publish(Message::HexPress(self.hit(p))).and_capture())
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) if state.dragging => {
                let p = cursor.position_in(bounds)?;
                Some(canvas::Action::publish(Message::HexDrag(self.hit(p))))
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
                state.dragging = false;
                None
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, text, .. }) if state.focused => {
                use keyboard::key::Named;
                let msg = match key.as_ref() {
                    keyboard::Key::Named(Named::ArrowLeft) => HexKey::Move(-1),
                    keyboard::Key::Named(Named::ArrowRight) => HexKey::Move(1),
                    keyboard::Key::Named(Named::ArrowUp) => HexKey::Move(-16),
                    keyboard::Key::Named(Named::ArrowDown) => HexKey::Move(16),
                    _ => HexKey::Digit(text.as_ref()?.chars().next().and_then(bytes::hex_digit)?),
                };
                Some(canvas::Action::publish(Message::HexKey(msg)).and_capture())
            }
            _ => None,
        }
    }

    fn draw(
        &self,
        state: &HexState,
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let p = theme.extended_palette();
        let (fg, weak, sel_bg) = (
            p.background.base.text,
            p.background.strong.color,
            p.primary.weak.color,
        );
        let put = |frame: &mut Frame, x: f32, y: f32, s: String, color: Color| {
            frame.fill_text(canvas::Text {
                content: s,
                position: Point::new(x, y),
                color,
                size: 13.0.into(),
                font: Font::MONOSPACE,
                ..Default::default()
            });
        };
        let visible = self
            .bytes
            .chunks(16)
            .enumerate()
            .skip(self.rows.start)
            .take(self.rows.len());
        for (row, chunk) in visible {
            let y = row as f32 * HEX_LH;
            put(&mut frame, 0.0, y, format!("{:08x}", row * 16), weak);
            for (j, &b) in chunk.iter().enumerate() {
                let i = row * 16 + j;
                let (hx, ax) = (HEX_CW * (10.0 + 3.0 * j as f32), HEX_CW * (60.0 + j as f32));
                if self.sel.contains(&i) || (self.sel.is_empty() && self.sel.start == i) {
                    let w = if self.sel.is_empty() { 1.0 } else { 2.0 };
                    frame.fill(
                        &Path::rectangle(Point::new(hx, y), iced::Size::new(HEX_CW * w, HEX_LH)),
                        sel_bg,
                    );
                    frame.fill(
                        &Path::rectangle(Point::new(ax, y), iced::Size::new(HEX_CW, HEX_LH)),
                        sel_bg,
                    );
                }
                let c = bytes::byte_to_char(b);
                let color = if bytes::is_marker(c) || b == b'\n' {
                    MARKER
                } else {
                    fg
                };
                put(&mut frame, hx, y, format!("{b:02x}"), color);
                put(
                    &mut frame,
                    ax,
                    y,
                    if (0x20..0x7f).contains(&b) {
                        c.to_string()
                    } else {
                        ".".into()
                    },
                    color,
                );
            }
        }
        if state.focused {
            frame.stroke(
                &Path::rectangle(Point::ORIGIN, bounds.size()),
                canvas::Stroke::default().with_color(sel_bg),
            );
        }
        vec![frame.into_geometry()]
    }
}
