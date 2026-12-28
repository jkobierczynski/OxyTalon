//! History list extras: the columns to show (right-click the header),
//! highlights and comments on flows, copying a flow as its URL, a curl
//! command or raw text, and saving its raw bytes to a file.

use std::collections::BTreeSet;
use std::path::PathBuf;

use egui::{Color32, RichText};
use oxytalon_api::pb;

use super::open_in_browser::Stored;
use super::organizer::{HIGHLIGHTS, highlight_color, swatch};
use super::{App, path_and_query};
use crate::client::{CopyAs, MAX_COPY_FLOWS};
use crate::export::flow_url;
use crate::state;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Col {
    Id,
    Method,
    Host,
    Path,
    Status,
    Length,
    Mime,
    Ext,
    Params,
    Title,
    Comment,
    Extracted,
    Time,
    Duration,
    Ttfb,
    Origin,
    Person,
    Component,
    SentBy,
    Tab,
    Identity,
    Test,
    Job,
    ReqType,
    ReqLength,
    Server,
    Location,
    Cookies,
    Ip,
    Tls,
    Version,
}

pub(super) struct ColDef {
    pub col: Col,
    /// Saved in the desktop config.
    pub key: &'static str,
    pub title: &'static str,
    pub width: f32,
    /// Shown until the user picks columns.
    pub default: bool,
    pub help: &'static str,
}

const fn def(
    col: Col,
    key: &'static str,
    title: &'static str,
    width: f32,
    default: bool,
    help: &'static str,
) -> ColDef {
    ColDef {
        col,
        key,
        title,
        width,
        default,
        help,
    }
}

/// Every column, in display order.
pub(super) const COLS: &[ColDef] = &[
    def(Col::Id, "id", "ID", 64.0, true, "Flow id"),
    def(
        Col::Method,
        "method",
        "Method",
        70.0,
        true,
        "Request method",
    ),
    def(
        Col::Host,
        "host",
        "Host",
        190.0,
        true,
        "Host, and the port when not the default",
    ),
    def(Col::Path, "path", "Path", 300.0, true, "Path and query"),
    def(
        Col::Status,
        "status",
        "Status",
        60.0,
        true,
        "Response status",
    ),
    def(
        Col::Length,
        "length",
        "Length",
        80.0,
        true,
        "Response body length",
    ),
    def(
        Col::Mime,
        "mime",
        "MIME",
        130.0,
        false,
        "Response media type",
    ),
    def(
        Col::Ext,
        "ext",
        "Ext",
        50.0,
        false,
        "File extension of the path",
    ),
    def(
        Col::Params,
        "params",
        "Params",
        56.0,
        false,
        "Query parameters",
    ),
    def(
        Col::Title,
        "title",
        "Title",
        200.0,
        true,
        "Page title of an HTML response",
    ),
    def(
        Col::Comment,
        "comment",
        "Comment",
        180.0,
        true,
        "Your comment (right-click a row)",
    ),
    def(
        Col::Extracted,
        "extracted",
        "Extracted",
        160.0,
        true,
        "Highlighter rules that matched (values in the flow's Extracted tab)",
    ),
    def(
        Col::Time,
        "time",
        "Time (UTC)",
        84.0,
        true,
        "When the request started",
    ),
    def(
        Col::Duration,
        "ms",
        "ms",
        56.0,
        true,
        "Milliseconds to the end of the response",
    ),
    def(
        Col::Ttfb,
        "ttfb",
        "TTFB ms",
        64.0,
        false,
        "Milliseconds to the first response byte",
    ),
    def(
        Col::Origin,
        "origin",
        "Origin",
        110.0,
        true,
        "Who sent it: proxy, system, user or agent",
    ),
    def(
        Col::Person,
        "person",
        "Person",
        90.0,
        false,
        "Who sent it, or whose proxy listener browser traffic came through",
    ),
    def(
        Col::Component,
        "component",
        "Tool",
        90.0,
        false,
        "Proxy, Replay, Fuzzer, scanner, crawl, macro...",
    ),
    def(
        Col::SentBy,
        "sent_by",
        "Sent by",
        250.0,
        false,
        "The code in the page that sent it: function, file, line and column (managed browser)",
    ),
    def(
        Col::Tab,
        "tab",
        "Tab",
        40.0,
        false,
        "The managed browser's tab it came from, numbered from 1 per launch",
    ),
    def(
        Col::Identity,
        "identity",
        "Identity",
        100.0,
        false,
        "Session profile it was sent as",
    ),
    def(
        Col::Test,
        "test",
        "Test",
        160.0,
        false,
        "Test case: payloads, replay session, macro step",
    ),
    def(Col::Job, "job", "Job", 56.0, false, "Job that sent it"),
    def(
        Col::ReqType,
        "req_type",
        "Req type",
        150.0,
        false,
        "Request media type",
    ),
    def(
        Col::ReqLength,
        "req_length",
        "Req length",
        80.0,
        false,
        "Request body length",
    ),
    def(
        Col::Server,
        "server",
        "Server",
        120.0,
        false,
        "Response Server header",
    ),
    def(
        Col::Location,
        "location",
        "Location",
        200.0,
        false,
        "Response Location header (redirects)",
    ),
    def(
        Col::Cookies,
        "cookies",
        "Set-Cookie",
        140.0,
        false,
        "Cookies the response sets",
    ),
    def(Col::Ip, "ip", "IP", 120.0, false, "Address connected to"),
    def(Col::Tls, "tls", "TLS", 44.0, false, "Sent over TLS"),
    def(
        Col::Version,
        "version",
        "Version",
        72.0,
        true,
        "HTTP version",
    ),
];

/// Which columns the config shows: the keys it lists, or the defaults.
pub(super) fn shown_from(keys: &[String]) -> Vec<bool> {
    if keys.is_empty() {
        return COLS.iter().map(|c| c.default).collect();
    }
    COLS.iter()
        .map(|c| keys.iter().any(|k| k == c.key))
        .collect()
}

/// The keys of the shown columns, empty for the defaults.
fn keys_of(shown: &[bool]) -> Vec<String> {
    if shown_from(&[]) == shown {
        return Vec::new();
    }
    COLS.iter()
        .zip(shown)
        .filter(|(_, s)| **s)
        .map(|(c, _)| c.key.to_string())
        .collect()
}

/// A highlight's colour: an Organizer colour name or `#rrggbb`.
pub(super) fn mark_color(h: &str) -> Option<Color32> {
    if let Some(c) = highlight_color(h) {
        return Some(c);
    }
    let hex = h.strip_prefix('#').filter(|x| x.len() == 6)?;
    let n = u32::from_str_radix(hex, 16).ok()?;
    Some(Color32::from_rgb((n >> 16) as u8, (n >> 8) as u8, n as u8))
}

fn hex(c: Color32) -> String {
    format!("#{:02x}{:02x}{:02x}", c.r(), c.g(), c.b())
}

/// The file extension of a path (`js`, `php`), if it has a short one.
fn extension(path: &str) -> &str {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let last = path.rsplit('/').next().unwrap_or(path);
    match last.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && (1..=8).contains(&ext.len()) => ext,
        _ => "",
    }
}

/// How many query parameters a target has.
fn params(target: &str) -> usize {
    let Some((_, q)) = target.split('#').next().unwrap_or(target).split_once('?') else {
        return 0;
    };
    q.split('&').filter(|p| !p.is_empty()).count()
}

fn opt(v: &Option<String>) -> String {
    v.clone().unwrap_or_default()
}

/// `placeOrder app.js:1:438` for `placeOrder (https://a.test/js/app.js?v=2:1:438)`:
/// the file's name without its address.
pub(super) fn short_code(sent_by: &str) -> String {
    let call = sent_by.strip_suffix(')').and_then(|s| s.rsplit_once(" ("));
    let (name, at) = match call {
        Some((name, at)) => (Some(name), at),
        None => (None, sent_by),
    };
    let Some((_, rest)) = at.split_once("://") else {
        return sent_by.to_string();
    };
    // The line and column stand behind the query.
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mut file = rest;
    let has_path = rest.contains('/');
    while has_path
        && let Some((before, n)) = file.rsplit_once(':')
        && digits(n)
    {
        file = before;
    }
    let place = &rest[file.len()..];
    let path = file.split(['?', '#']).next().unwrap_or(file);
    let short = match path.split_once('/') {
        Some((_, p)) if !p.is_empty() => p.trim_end_matches('/').rsplit('/').next().unwrap_or(p),
        _ => "/",
    };
    match name {
        Some(n) => format!("{n} {short}{place}"),
        None => format!("{short}{place}"),
    }
}

pub(super) fn cell(f: &pb::FlowSummary, c: Col) -> String {
    match c {
        Col::Id => f.id.to_string(),
        Col::Method => f.method.clone(),
        Col::Host => {
            let default =
                (f.scheme == "https" && f.port == 443) || (f.scheme == "http" && f.port == 80);
            if default || f.port == 0 {
                f.host.clone()
            } else {
                format!("{}:{}", f.host, f.port)
            }
        }
        Col::Path => path_and_query(&f.target).unwrap_or(&f.path).to_string(),
        Col::Status => match (f.status, &f.error) {
            (Some(s), _) => s.to_string(),
            (None, Some(_)) => "ERR".into(),
            (None, None) => "—".into(),
        },
        Col::Length => f.response_body_len.map(state::size).unwrap_or_default(),
        Col::Mime => opt(&f.content_type),
        Col::Ext => extension(&f.path).to_string(),
        Col::Params => match params(&f.target) {
            0 => String::new(),
            n => n.to_string(),
        },
        Col::Title => opt(&f.title),
        Col::Comment => opt(&f.comment),
        Col::Extracted => f.extracts.join(", "),
        Col::Time => state::clock(f.started_ms),
        Col::Duration => f.duration_ms.map(|d| d.to_string()).unwrap_or_default(),
        Col::Ttfb => f.ttfb_ms.map(|d| d.to_string()).unwrap_or_default(),
        Col::Origin => f.origin.clone(),
        Col::Person => opt(&f.person),
        Col::Component => opt(&f.component),
        Col::SentBy => f.sent_by.as_deref().map(short_code).unwrap_or_default(),
        Col::Tab => f.tab.map(|t| t.to_string()).unwrap_or_default(),
        Col::Identity => opt(&f.identity),
        Col::Test => opt(&f.test),
        Col::Job => f.job_id.map(|j| j.to_string()).unwrap_or_default(),
        Col::ReqType => opt(&f.request_content_type),
        Col::ReqLength => match f.request_body_len {
            0 => String::new(),
            n => state::size(n),
        },
        Col::Server => opt(&f.server),
        Col::Location => opt(&f.location),
        Col::Cookies => opt(&f.set_cookies),
        Col::Ip => opt(&f.ip),
        Col::Tls => if f.tls { "✔" } else { "" }.into(),
        Col::Version => f.http_version.clone(),
    }
}

/// Which raw bytes to save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SavePart {
    Request,
    Response,
    Both,
}

impl SavePart {
    fn file_suffix(self) -> &'static str {
        match self {
            SavePart::Request => "request",
            SavePart::Response => "response",
            SavePart::Both => "exchange",
        }
    }
}

struct SaveForm {
    id: i64,
    has_response: bool,
    part: SavePart,
    path: String,
    credentials: bool,
}

struct CommentForm {
    ids: Vec<i64>,
    text: String,
}

/// A History column: one of [`COLS`], a header column (its index in
/// [`HistoryUi::header_cols`]), or an extension column (its index in
/// [`HistoryUi::ext_cols`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ColRef {
    Builtin(usize),
    Header(usize),
    Ext(usize),
}

/// An extension History column: the extension and column it fills from,
/// with the column's title. Shown as `ext/column` in the config.
#[derive(Debug, Clone)]
pub(super) struct ExtCol {
    pub ext: String,
    pub col: String,
    pub title: String,
}

impl ExtCol {
    /// Its `ext/column` key for the config.
    pub fn key(&self) -> String {
        format!("{}/{}", self.ext, self.col)
    }
}

/// Most extension columns.
const MAX_EXT_COLUMNS: usize = 8;
const EXT_WIDTH: f32 = 140.0;

/// Most header columns (`oxytalon_core::MAX_HEADER_COLUMNS`).
const MAX_HEADER_COLUMNS: usize = 8;
const HEADER_WIDTH: f32 = 160.0;

/// A header column name as the daemon takes it: `NAME`, `resp:NAME` or
/// `req:NAME`, the name a header token.
fn check_header_column(n: &str) -> Result<String, String> {
    let n = n.trim();
    let name = match n.split_once(':') {
        Some((side, name))
            if side.eq_ignore_ascii_case("req") || side.eq_ignore_ascii_case("resp") =>
        {
            name
        }
        Some(_) => return Err("give NAME, req:NAME or resp:NAME".into()),
        None => n,
    };
    let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if name.is_empty() || name.len() > 100 || !name.bytes().all(token) {
        return Err(format!("{n:?} is not a header name"));
    }
    Ok(n.to_string())
}

/// A filter value, quoted for the query language.
fn quoted(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `filter` narrowed by `clause` (ANDed).
pub(super) fn and_filter(filter: &str, clause: &str) -> String {
    match filter.trim() {
        "" => clause.to_string(),
        f => format!("({f}) AND {clause}"),
    }
}

/// The query clause for a row's host (and port, when not the default).
fn host_clause(f: &pb::FlowSummary) -> String {
    let default = (f.scheme == "https" && f.port == 443) || (f.scheme == "http" && f.port == 80);
    if default || f.port == 0 {
        format!("host:{}", quoted(&f.host))
    } else {
        format!("(host:{} AND port={})", quoted(&f.host), f.port)
    }
}

fn path_clause(f: &pb::FlowSummary) -> String {
    format!("path={}", quoted(&f.path))
}

pub(super) struct HistoryUi {
    /// Copied requests and responses keep their credentials.
    pub copy_credentials: bool,
    pub widths: Vec<f32>,
    pub shown: Vec<bool>,
    pub resize_from: f32,
    /// Header columns (`Server`, `req:Authorization`) and their widths.
    pub header_cols: Vec<String>,
    pub header_widths: Vec<f32>,
    header_input: String,
    header_error: Option<String>,
    /// A header column to remove at the start of the next frame: the menu
    /// is drawn while the table walks its columns, so removing one there
    /// would leave the table indexing a column that is gone.
    remove_header: Option<usize>,
    /// Extension columns (`ext/column`) and their widths.
    pub ext_cols: Vec<ExtCol>,
    pub ext_widths: Vec<f32>,
    /// An extension column to remove before the next frame (as `remove_header`).
    remove_ext: Option<usize>,
    /// Rows selected together (Ctrl+click, Shift+click); the bulk menu
    /// acts on them when there are several.
    pub selection: BTreeSet<i64>,
    /// Where a Shift+click range starts.
    pub anchor: Option<i64>,
    /// The colour "Custom" in the highlight menu offers.
    custom: Color32,
    comment: Option<CommentForm>,
    save: Option<SaveForm>,
    /// Text to put on the clipboard (needs the frame's context).
    pub copy: Option<String>,
    /// Flows that arrived while the list was scrolled away from its live end.
    pub unseen: usize,
    /// Scroll to the live end on the next frame.
    pub to_live_end: bool,
    /// Scroll to the first row on the next frame (the list started over).
    pub to_start: bool,
    /// The first row in view last frame and where it stood, to keep it there
    /// when new flows come in above it in the order of a column.
    pub top_row: Option<(i64, usize)>,
    /// Rows the table showed last frame: what Page Up and Page Down move.
    pub page: usize,
}

impl HistoryUi {
    pub fn new(columns: &[String], headers: &[String], ext_columns: &[String]) -> Self {
        let header_cols: Vec<String> = headers
            .iter()
            .filter_map(|h| check_header_column(h).ok())
            .take(MAX_HEADER_COLUMNS)
            .collect();
        let ext_cols: Vec<ExtCol> = ext_columns
            .iter()
            .filter_map(|k| {
                let (ext, col) = k.split_once('/')?;
                Some(ExtCol {
                    ext: ext.to_string(),
                    col: col.to_string(),
                    title: col.to_string(),
                })
            })
            .take(MAX_EXT_COLUMNS)
            .collect();
        HistoryUi {
            copy_credentials: false,
            widths: COLS.iter().map(|c| c.width).collect(),
            shown: shown_from(columns),
            resize_from: 0.0,
            header_widths: vec![HEADER_WIDTH; header_cols.len()],
            header_cols,
            header_input: String::new(),
            header_error: None,
            remove_header: None,
            ext_widths: vec![EXT_WIDTH; ext_cols.len()],
            ext_cols,
            remove_ext: None,
            selection: BTreeSet::new(),
            page: 20,
            anchor: None,
            custom: Color32::from_rgb(120, 90, 200),
            comment: None,
            save: None,
            copy: None,
            unseen: 0,
            to_live_end: false,
            to_start: false,
            top_row: None,
        }
    }

    /// How the daemon names the order of a column, and whether its first
    /// click lists the smallest first: text from A, numbers from the
    /// largest. An extension's columns are filled here, so they have none.
    pub fn sort_of(&self, c: ColRef) -> Option<(String, bool)> {
        match c {
            ColRef::Builtin(i) if COLS[i].col == Col::Id => Some((String::new(), false)),
            ColRef::Builtin(i) => {
                let number = matches!(
                    COLS[i].col,
                    Col::Status
                        | Col::Length
                        | Col::Params
                        | Col::Time
                        | Col::Duration
                        | Col::Ttfb
                        | Col::Tab
                        | Col::Job
                        | Col::ReqLength
                        | Col::Tls
                );
                Some((COLS[i].key.to_string(), !number))
            }
            ColRef::Header(i) => {
                let name = &self.header_cols[i];
                let sort = match name.split_once(':') {
                    Some((side, name)) => format!("{}:{name}", side.to_ascii_lowercase()),
                    None => format!("resp:{name}"),
                };
                Some((sort, true))
            }
            ColRef::Ext(_) => None,
        }
    }

    /// The columns shown, in order: the chosen ones, then header columns,
    /// then extension columns.
    pub fn visible(&self) -> Vec<ColRef> {
        (0..COLS.len())
            .filter(|i| self.shown[*i])
            .map(ColRef::Builtin)
            .chain((0..self.header_cols.len()).map(ColRef::Header))
            .chain((0..self.ext_cols.len()).map(ColRef::Ext))
            .collect()
    }

    pub fn width(&self, c: ColRef) -> f32 {
        match c {
            ColRef::Builtin(i) => self.widths[i],
            ColRef::Header(i) => self.header_widths[i],
            ColRef::Ext(i) => self.ext_widths[i],
        }
    }

    pub fn width_mut(&mut self, c: ColRef) -> &mut f32 {
        match c {
            ColRef::Builtin(i) => &mut self.widths[i],
            ColRef::Header(i) => &mut self.header_widths[i],
            ColRef::Ext(i) => &mut self.ext_widths[i],
        }
    }

    pub fn title(&self, c: ColRef) -> String {
        match c {
            ColRef::Builtin(i) => COLS[i].title.to_string(),
            ColRef::Header(i) => self.header_cols[i].clone(),
            ColRef::Ext(i) => self.ext_cols[i].title.clone(),
        }
    }

    /// The extension and column an [`ColRef::Ext`] points at.
    pub fn ext_col(&self, i: usize) -> (String, String) {
        let c = &self.ext_cols[i];
        (c.ext.clone(), c.col.clone())
    }

    /// Fill each extension column's title from a loaded extension list (the
    /// config stores only `ext/column`). Unknown columns keep the column
    /// name as their title.
    pub fn set_ext_titles(&mut self, exts: &[pb::ExtensionInfo]) {
        for e in &mut self.ext_cols {
            if let Some(x) = exts.iter().find(|x| x.id == e.ext)
                && let Some(c) = x.columns.iter().find(|c| c.name == e.col)
            {
                e.title = c.title.clone();
            }
        }
    }

    /// Remove the extension column the menu asked to remove, if any.
    pub fn take_ext_removal(&mut self) -> bool {
        match self.remove_ext.take() {
            Some(i) if i < self.ext_cols.len() => {
                self.ext_cols.remove(i);
                self.ext_widths.remove(i);
                true
            }
            _ => false,
        }
    }

    /// Remove the header column the menu asked to remove, if any; `true`
    /// when one was removed.
    pub fn take_header_removal(&mut self) -> bool {
        match self.remove_header.take() {
            Some(i) if i < self.header_cols.len() => {
                self.header_cols.remove(i);
                self.header_widths.remove(i);
                true
            }
            _ => false,
        }
    }

    pub fn help(&self, c: ColRef) -> String {
        match c {
            ColRef::Builtin(i) => COLS[i].help.to_string(),
            ColRef::Header(i) => format!("Header column: {}", self.header_cols[i]),
            ColRef::Ext(i) => {
                let e = &self.ext_cols[i];
                format!("Extension column: {}/{}", e.ext, e.col)
            }
        }
    }

    /// The text for a built-in or header cell. An extension cell is drawn
    /// from the [`ExtCells`](crate::app::ext_cells::ExtCells) cache, not
    /// here, since filling it is an asynchronous call.
    pub fn cell(&self, row: &pb::FlowSummary, c: ColRef) -> String {
        match c {
            ColRef::Builtin(i) => cell(row, COLS[i].col),
            ColRef::Header(i) => row
                .headers
                .get(&self.header_cols[i])
                .cloned()
                .unwrap_or_default(),
            ColRef::Ext(_) => String::new(),
        }
    }
}

/// The header's right-click menu. It stays open while you tick columns or
/// type a header name; a click outside it (or Escape) closes it.
pub(super) fn columns_popup(header: &egui::Response) -> egui::Popup<'_> {
    egui::Popup::context_menu(header).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
}

impl App {
    /// The header's right-click menu: which columns to show, and header
    /// columns.
    pub(super) fn history_columns_menu(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Columns").strong());
        let mut changed = false;
        egui::ScrollArea::vertical()
            .max_height(crate::panes::z(380.0))
            .show(ui, |ui| {
                for (i, c) in COLS.iter().enumerate() {
                    // Keep at least one column.
                    let last =
                        self.hist.shown[i] && self.hist.shown.iter().filter(|s| **s).count() == 1;
                    ui.add_enabled_ui(!last, |ui| {
                        changed |= ui
                            .checkbox(&mut self.hist.shown[i], c.title)
                            .on_hover_text(c.help)
                            .changed();
                    });
                }
            });
        ui.separator();
        if ui.button("Default columns").clicked() {
            self.hist.shown = shown_from(&[]);
            self.hist.widths = COLS.iter().map(|c| c.width).collect();
            changed = true;
            ui.close();
        }
        if changed {
            self.config.history_columns = keys_of(&self.hist.shown);
            self.save_config();
        }
        ui.separator();
        ui.label(RichText::new("Header columns").strong())
            .on_hover_text(
                "Show a header's value: NAME for the response, req:NAME for the request",
            );
        let mut headers_changed = false;
        let mut remove = None;
        for (i, h) in self.hist.header_cols.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(h).monospace());
                if ui
                    .small_button("✕")
                    .on_hover_text("Remove this column")
                    .clicked()
                {
                    remove = Some(i);
                }
            });
        }
        if remove.is_some() {
            // Applied by `history_header_removal` before the next frame's table.
            self.hist.remove_header = remove;
        }
        if self.hist.header_cols.len() < MAX_HEADER_COLUMNS {
            ui.horizontal(|ui| {
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.hist.header_input)
                        .desired_width(crate::panes::z(150.0))
                        .hint_text("X-Powered-By, req:Authorization"),
                );
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let typed = !self.hist.header_input.trim().is_empty();
                let add = ui.add_enabled(typed, egui::Button::new("Add")).clicked();
                if typed && (add || enter) {
                    match check_header_column(&self.hist.header_input) {
                        Ok(h) if self.hist.header_cols.contains(&h) => {
                            self.hist.header_error = Some(format!("{h} is shown already"));
                        }
                        Ok(h) => {
                            self.hist.header_cols.push(h);
                            self.hist.header_widths.push(HEADER_WIDTH);
                            self.hist.header_input.clear();
                            self.hist.header_error = None;
                            headers_changed = true;
                        }
                        Err(e) => self.hist.header_error = Some(e),
                    }
                }
            });
            if let Some(e) = &self.hist.header_error {
                ui.colored_label(super::RED, e);
            }
        }
        if headers_changed {
            self.header_columns_changed();
        }
        self.extension_columns_menu(ui);
    }

    /// The "Extension columns" part of the column menu: the columns the
    /// loaded extensions offer, each toggled on or off.
    fn extension_columns_menu(&mut self, ui: &mut egui::Ui) {
        let offered = self.extensions.columns();
        if offered.is_empty() {
            return;
        }
        ui.separator();
        ui.label(RichText::new("Extension columns").strong())
            .on_hover_text(
                "A column an extension fills, by running one of its read commands per row",
            );
        let mut changed = false;
        for (ext, col, title) in offered {
            let shown = self
                .hist
                .ext_cols
                .iter()
                .position(|e| e.ext == ext && e.col == col);
            let mut on = shown.is_some();
            let full = self.hist.ext_cols.len() >= MAX_EXT_COLUMNS;
            let r = ui
                .add_enabled(on || !full, egui::Checkbox::new(&mut on, &title))
                .on_hover_text(format!("{ext}/{col}"));
            if r.changed() {
                match (on, shown) {
                    (true, None) => {
                        self.hist.ext_cols.push(ExtCol {
                            ext: ext.clone(),
                            col: col.clone(),
                            title: title.clone(),
                        });
                        self.hist.ext_widths.push(EXT_WIDTH);
                        changed = true;
                    }
                    // Removal is applied before the next frame's table (as a
                    // header column's), which then saves the config.
                    (false, Some(i)) => self.hist.remove_ext = Some(i),
                    _ => {}
                }
            }
        }
        if changed {
            self.ext_columns_changed();
        }
    }

    /// Apply a header column removal asked for in the column menu. Called
    /// before the table takes its columns for the frame.
    pub(super) fn history_header_removal(&mut self) {
        if self.hist.take_header_removal() {
            self.header_columns_changed();
        }
    }

    /// Apply an extension column removal asked for in the column menu.
    pub(super) fn history_ext_removal(&mut self) {
        if self.hist.take_ext_removal() {
            self.ext_columns_changed();
        }
    }

    fn header_columns_changed(&mut self) {
        self.config.history_header_columns = self.hist.header_cols.clone();
        self.save_config();
        self.history.headers = self.hist.header_cols.clone();
        // The shared list asks for header values: reload it with the query
        // of the view on screen (History's filter, or the Site map's).
        self.restart_history(self.history.oldest_first);
    }

    fn ext_columns_changed(&mut self) {
        self.config.history_ext_columns = self.hist.ext_cols.iter().map(ExtCol::key).collect();
        self.save_config();
    }

    /// A row click: plain selects one flow, Ctrl (Cmd) adds or removes it,
    /// Shift selects the range from the last click.
    pub(super) fn history_click(&mut self, id: i64, m: egui::Modifiers) {
        let pos = |a: &App, id: i64| a.history.rows.iter().position(|r| r.id == id);
        if m.shift
            && let Some(anchor) = self.hist.anchor
            && let (Some(a), Some(b)) = (pos(self, anchor), pos(self, id))
        {
            let (lo, hi) = (a.min(b), a.max(b));
            self.hist.selection = self.history.rows.range(lo..=hi).map(|r| r.id).collect();
        } else if m.command {
            if self.hist.selection.is_empty()
                && let Some(cur) = self.selected_flow
            {
                self.hist.selection.insert(cur);
            }
            if !self.hist.selection.remove(&id) {
                self.hist.selection.insert(id);
            }
            self.hist.anchor = Some(id);
        } else {
            self.hist.selection = BTreeSet::from([id]);
            self.hist.anchor = Some(id);
        }
        self.select_flow(id);
    }

    /// Show a flow from another view in History: select it alone, load its
    /// detail and scroll the table to its row, paging back until the row
    /// is loaded ([`reveal_step`]).
    pub(super) fn open_in_history(&mut self, id: i64) {
        self.view = super::View::History;
        self.hist.selection = BTreeSet::from([id]);
        self.hist.anchor = Some(id);
        self.select_flow(id);
        self.reveal_flow = Some(id);
        self.reveal_quiet = false;
        self.scroll_to_selected = true;
    }

    /// Load History again from the start with `q`, keeping the current
    /// order. The old scroll position means nothing in the new list: show
    /// the selected flow if the new list has it, else the first rows.
    pub(super) fn start_history(&mut self, q: String, oldest_first: bool) {
        self.history.reset(&q, oldest_first);
        self.hist.unseen = 0;
        self.hist.top_row = None;
        self.hist.to_start = true;
        // In the order of a column the flow can be anywhere, and what was
        // asked for is the start of the list.
        if self.history.sorted() {
            self.reveal_flow = None;
            self.scroll_to_selected = false;
        } else if let Some(id) = self.selected_flow {
            self.reveal_flow = Some(id);
            self.reveal_quiet = true;
            self.scroll_to_selected = true;
        }
    }

    /// A click on the header of column `c`: order by it, then the other way
    /// round, then newest first again.
    pub(super) fn sort_history(&mut self, c: ColRef) {
        let Some((sort, ascending)) = self.hist.sort_of(c) else {
            return;
        };
        let now = (self.history.sort.as_str(), self.history.oldest_first);
        let next = if sort.is_empty() {
            (String::new(), now.0.is_empty() && !now.1)
        } else if now.0 != sort {
            (sort, ascending)
        } else if now.1 == ascending {
            (sort, !ascending)
        } else {
            (String::new(), false)
        };
        self.history.sort = next.0;
        self.restart_history(next.1);
    }

    /// Reload the shared flow list for the view on screen: History's own
    /// filter in History, the selected node's query in the Site map. Used
    /// when the order changes, a connection opens, or the view switches.
    pub(super) fn restart_history(&mut self, oldest_first: bool) {
        let q = if self.view == super::View::SiteMap {
            self.sitemap_sync_flow_filter();
            self.sitemap.flow_filter.trim().to_string()
        } else {
            self.history_query()
        };
        self.start_history(q, oldest_first);
    }

    /// Carry out what a job result's row menu chose.
    pub(super) fn result_menu_act(&mut self, act: ResultAct) {
        match act {
            ResultAct::Open(id) => self.open_in_history(id),
            ResultAct::Replay(id) => self.backend.create_replay(id),
            ResultAct::Save { job, seq } => {
                self.organizer_save_form(super::organizer::SaveTarget::Result { job, seq })
            }
        }
    }

    /// Whether a row shows as selected.
    pub(super) fn history_is_selected(&self, id: i64) -> bool {
        if self.hist.selection.len() > 1 {
            self.hist.selection.contains(&id)
        } else {
            self.selected_flow == Some(id)
        }
    }

    /// What a row's menu acts on: the selection when the row is in it and
    /// it holds several flows (in list order), else the row.
    fn history_menu_ids(&self, id: i64) -> Vec<i64> {
        if self.hist.selection.len() > 1 && self.hist.selection.contains(&id) {
            self.history
                .rows
                .iter()
                .map(|r| r.id)
                .filter(|i| self.hist.selection.contains(i))
                .collect()
        } else {
            vec![id]
        }
    }

    /// The menu of several selected flows. Returns false when the row's
    /// own menu should show instead.
    pub(super) fn history_bulk_menu(&mut self, ui: &mut egui::Ui, id: i64) -> bool {
        let ids = self.history_menu_ids(id);
        if ids.len() < 2 {
            return false;
        }
        let n = ids.len();
        ui.label(RichText::new(format!("{n} flows selected")).strong());
        if ui.button(format!("Send {n} to Replay")).clicked() {
            for &i in &ids {
                self.backend.create_replay(i);
            }
            ui.close();
        }
        if self.modules.has_action("stepper.send_to")
            && ui
                .button(format!("Send {n} to Stepper"))
                .on_hover_text(
                    "Chain them in the order they were captured, linking the values one answer gives and a later request uses",
                )
                .clicked()
        {
            self.stepper_from_flows(&ids);
            ui.close();
        }
        if self.modules.has_action("compare.send_to")
            && ui.button(format!("Send {n} to Comparer")).clicked()
        {
            for &i in &ids {
                self.compare_from_flow(i);
            }
            ui.close();
        }
        if !self.modules.ext_actions("flows").is_empty() {
            ui.separator();
            self.ext_action_items(ui, "flows", &serde_json::json!({ "flows": ids.clone() }));
        }
        ui.separator();
        self.history_copy_items(ui, &ids, None);
        ui.separator();
        self.history_mark_items(ui, &ids, None, None);
        ui.separator();
        if ui.button("Clear selection").clicked() {
            self.hist.selection.clear();
            ui.close();
        }
        true
    }

    /// The copy entries for `ids`; `row` when it is one flow.
    fn history_copy_items(
        &mut self,
        ui: &mut egui::Ui,
        ids: &[i64],
        row: Option<&pb::FlowSummary>,
    ) {
        let many = ids.len() > 1;
        if ui
            .button(if many { "Copy URLs" } else { "Copy URL" })
            .clicked()
        {
            let urls: Vec<String> = ids
                .iter()
                .filter_map(|i| self.history.rows.iter().find(|r| r.id == *i))
                .map(|r| flow_url(&r.scheme, &r.host, r.port, &r.target))
                .collect();
            self.hist.copy = Some(urls.join("\n"));
            ui.close();
        }
        let too_many = ids.len() > MAX_COPY_FLOWS;
        let tip = if too_many {
            format!("Copy at most {MAX_COPY_FLOWS} flows at a time")
        } else {
            "Same method, URL, headers and body; Content-Length is left to curl".into()
        };
        if ui
            .add_enabled(!too_many, egui::Button::new("Copy as curl command (bash)"))
            .on_hover_text(tip)
            .on_disabled_hover_text(format!("Copy at most {MAX_COPY_FLOWS} flows at a time"))
            .clicked()
        {
            self.backend
                .flow_copy(ids.to_vec(), CopyAs::Curl, self.hist.copy_credentials);
            ui.close();
        }
        ui.add_enabled_ui(!too_many, |ui| {
            ui.menu_button("Copy as", |ui| {
                for (how, label) in [
                    (CopyAs::Python, "Python requests"),
                    (CopyAs::PowerShell, "PowerShell (7+)"),
                    (CopyAs::Request, "Raw request"),
                    (CopyAs::Response, "Raw response"),
                ] {
                    let ok =
                        how != CopyAs::Response || many || row.is_some_and(|r| r.status.is_some());
                    if ui.add_enabled(ok, egui::Button::new(label)).clicked() {
                        self.backend
                            .flow_copy(ids.to_vec(), how, self.hist.copy_credentials);
                        ui.close();
                    }
                }
                ui.separator();
                super::hidden::switch(ui, &mut self.hist.copy_credentials);
            });
        });
    }

    /// The highlight and comment entries for `ids`.
    fn history_mark_items(
        &mut self,
        ui: &mut egui::Ui,
        ids: &[i64],
        highlight: Option<&str>,
        comment: Option<&str>,
    ) {
        ui.menu_button("Highlight", |ui| {
            ui.horizontal(|ui| {
                if swatch(ui, None, highlight.is_none() && ids.len() == 1)
                    .on_hover_text("none")
                    .clicked()
                {
                    self.backend
                        .mark_flows(ids.to_vec(), Some("none".into()), None);
                    ui.close();
                }
                for h in HIGHLIGHTS {
                    if swatch(ui, highlight_color(h), highlight == Some(h))
                        .on_hover_text(h)
                        .clicked()
                    {
                        self.backend.mark_flows(ids.to_vec(), Some(h.into()), None);
                        ui.close();
                    }
                }
            });
            ui.separator();
            ui.label("Custom colour");
            egui::color_picker::color_picker_color32(
                ui,
                &mut self.hist.custom,
                egui::color_picker::Alpha::Opaque,
            );
            let custom = hex(self.hist.custom);
            if ui.button(format!("Use {custom}")).clicked() {
                self.backend.mark_flows(ids.to_vec(), Some(custom), None);
                ui.close();
            }
        });
        let label = match (ids.len(), comment) {
            (1, Some(_)) => "Edit comment…".to_string(),
            (1, None) => "Add comment…".to_string(),
            (n, _) => format!("Comment on {n} flows…"),
        };
        if ui.button(label).clicked() {
            self.comment_form(ids.to_vec(), comment.unwrap_or_default().to_string());
            ui.close();
        }
    }

    pub(super) fn comment_form(&mut self, ids: Vec<i64>, text: String) {
        self.hist.comment = Some(CommentForm { ids, text });
    }

    /// The row menu's copy, save, filter, highlight and comment entries.
    pub(super) fn history_row_menu(&mut self, ui: &mut egui::Ui, row: &pb::FlowSummary) {
        let id = row.id;
        self.browser_menu(ui, Stored::Flow(id), row.status.is_some());
        self.history_copy_items(ui, &[id], Some(row));
        if ui
            .button("Save raw to file…")
            .on_hover_text("The request, the response or both")
            .clicked()
        {
            let part = SavePart::Request;
            self.hist.save = Some(SaveForm {
                id,
                has_response: row.status.is_some(),
                part,
                path: save_path(id, part),
                credentials: false,
            });
            ui.close();
        }
        ui.menu_button("Filter", |ui| {
            let (host, path) = (host_clause(row), path_clause(row));
            let host_name = match row.port {
                80 | 443 | 0 => row.host.clone(),
                p => format!("{}:{p}", row.host),
            };
            let items = [
                (format!("Only {host_name}"), host.clone()),
                (format!("Only {}", row.path), path.clone()),
                (
                    format!("Only {host_name}{}", row.path),
                    format!("{host} AND {path}"),
                ),
                (format!("Hide {host_name}"), format!("NOT {host}")),
                (format!("Hide {}", row.path), format!("NOT {path}")),
            ];
            for (label, clause) in items {
                if ui
                    .button(label)
                    .on_hover_text(format!("Adds {clause} to the filter"))
                    .clicked()
                {
                    if self.view == super::View::SiteMap {
                        self.sitemap_add_row_filter(&clause);
                    } else {
                        self.filter_input = and_filter(&self.filter_input, &clause);
                        self.apply_filter();
                    }
                    ui.close();
                }
            }
        });
        let ext = self.modules.ext_actions("flows");
        if !ext.is_empty() {
            ui.separator();
            self.ext_action_items(ui, "flows", &serde_json::json!({ "flows": [id] }));
        }
        ui.separator();
        self.history_mark_items(ui, &[id], row.highlight.as_deref(), row.comment.as_deref());
    }

    pub(super) fn history_marked(
        &mut self,
        ids: &[i64],
        highlight: Option<&str>,
        comment: Option<&str>,
    ) {
        self.history.on_marked(ids, highlight, comment);
    }

    /// The comment and save dialogs, drawn over every view.
    pub(super) fn history_dialogs(&mut self, ctx: &egui::Context) {
        if let Some(t) = self.hist.copy.take() {
            ctx.copy_text(t);
        }
        if let Some(form) = &mut self.hist.comment {
            let mut done: Option<Option<String>> = None;
            let r = egui::Modal::new(egui::Id::unique("history-comment")).show(ctx, |ui| {
                ui.set_width(crate::panes::z(440.0));
                ui.heading(match form.ids.as_slice() {
                    [id] => format!("Comment on #{id}"),
                    ids => format!("Comment on {} flows", ids.len()),
                });
                let edit = ui.add(
                    egui::TextEdit::multiline(&mut form.text)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .hint_text("What to remember about this request"),
                );
                if !edit.has_focus() && form.text.is_empty() {
                    edit.request_focus();
                }
                let long = form.text.trim().len() > COMMENT_MAX;
                if long {
                    ui.colored_label(
                        super::RED,
                        format!("A comment is at most {COMMENT_MAX} bytes."),
                    );
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(!long, egui::Button::new("Save")).clicked() {
                        done = Some(Some(form.text.clone()));
                    }
                    if ui.button("Remove comment").clicked() {
                        done = Some(Some(String::new()));
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(None);
                    }
                });
            });
            if r.should_close() {
                done.get_or_insert(None);
            }
            if let Some(d) = done {
                let ids = std::mem::take(&mut form.ids);
                self.hist.comment = None;
                if let Some(text) = d {
                    self.backend.mark_flows(ids, None, Some(text));
                }
            }
        }
        if let Some(form) = &mut self.hist.save {
            let mut done: Option<bool> = None;
            let r = egui::Modal::new(egui::Id::unique("history-save")).show(ctx, |ui| {
                ui.set_width(crate::panes::z(460.0));
                ui.heading(format!("Save #{} raw", form.id));
                ui.label(
                    RichText::new(
                        "The bytes as captured, heads and bodies (chunked and gzip left in place).",
                    )
                    .weak(),
                );
                ui.horizontal(|ui| {
                    for (p, label) in [
                        (SavePart::Request, "Request"),
                        (SavePart::Response, "Response"),
                        (SavePart::Both, "Both"),
                    ] {
                        let ok = p == SavePart::Request || form.has_response;
                        if ui
                            .add_enabled(ok, egui::RadioButton::new(form.part == p, label))
                            .clicked()
                        {
                            // Follow the part in the default file name.
                            if form.path == save_path(form.id, form.part) {
                                form.path = save_path(form.id, p);
                            }
                            form.part = p;
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("File");
                    ui.add(
                        egui::TextEdit::singleline(&mut form.path)
                            .desired_width(crate::panes::z(360.0)),
                    );
                });
                super::hidden::switch(ui, &mut form.credentials).on_hover_text(
                    "On: exactly the bytes as captured. Off: a compressed body is written decoded",
                );
                ui.label(RichText::new("On this machine; an existing file is replaced.").weak());
                ui.horizontal(|ui| {
                    let ok = !form.path.trim().is_empty();
                    if ui.add_enabled(ok, egui::Button::new("Save")).clicked() {
                        done = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(false);
                    }
                });
            });
            if r.should_close() {
                done.get_or_insert(false);
            }
            if let Some(save) = done {
                let SaveForm {
                    id,
                    part,
                    path,
                    credentials,
                    ..
                } = self.hist.save.take().expect("open");
                if save {
                    self.backend.flow_save(
                        id,
                        PathBuf::from(path.trim()),
                        part != SavePart::Response,
                        part != SavePart::Request,
                        credentials,
                    );
                }
            }
        }
    }
}

/// Longest comment the daemon takes (`oxytalon_core::COMMENT_MAX`).
const COMMENT_MAX: usize = 4096;

/// What a job result's right-click menu (Crawler, Discovery) chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResultAct {
    Open(i64),
    Replay(i64),
    Save { job: i64, seq: u64 },
}

/// The right-click menu of a job result row: open its flow in History,
/// send it to Replay, or file the result in the Organizer.
pub(super) fn result_menu(
    resp: &egui::Response,
    job: Option<i64>,
    seq: u64,
    flow: Option<i64>,
) -> Option<ResultAct> {
    let mut act = None;
    resp.context_menu(|ui| {
        match flow {
            Some(id) => {
                if ui.button(format!("Open flow #{id} in History")).clicked() {
                    act = Some(ResultAct::Open(id));
                }
                if ui.button("Send to Replay").clicked() {
                    act = Some(ResultAct::Replay(id));
                }
            }
            None => {
                ui.label(RichText::new("No flow recorded").weak());
            }
        }
        if let Some(job) = job
            && ui
                .button("Save to Organizer…")
                .on_hover_text("File this result as evidence: a collection, tags, a note")
                .clicked()
        {
            act = Some(ResultAct::Save { job, seq });
        }
        if act.is_some() {
            ui.close();
        }
    });
    act
}

/// Rows History loads at most while looking for a flow to reveal.
pub(super) const REVEAL_MAX_ROWS: usize = 20_000;

/// What to do for a flow to reveal whose row is not loaded.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reveal {
    /// Load the next page.
    Page,
    /// A page is on its way.
    Wait,
    /// It will not show up; why.
    Missing(&'static str),
}

/// The next step towards showing flow `id` in `history` (its row is not
/// loaded yet). In a listing ordered by id a flow beyond the newest row (or,
/// oldest first, before the first) is not in it.
pub(super) fn reveal_step(history: &state::History, id: i64) -> Reveal {
    if history.filter_error.is_some() {
        return Reveal::Missing("the filter is invalid");
    }
    if history.is_loading() {
        return Reveal::Wait;
    }
    let beyond = !history.sorted()
        && history.rows.front().is_some_and(|first| {
            if history.oldest_first {
                id < first.id
            } else {
                id > first.id
            }
        });
    if beyond || history.at_end() {
        return Reveal::Missing("the filter hides it");
    }
    if history.len() >= REVEAL_MAX_ROWS {
        return Reveal::Missing("it is too far back; filter by its id");
    }
    Reveal::Page
}

fn save_path(id: i64, part: SavePart) -> String {
    crate::config::default_export_path(&format!("flow-{id}-{}.raw", part.file_suffix()))
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_named_by_its_file() {
        for (full, short) in [
            (
                "placeOrder (https://a.test/js/app.js?v=2:1:438)",
                "placeOrder app.js:1:438",
            ),
            (
                "(anonymous) (http://a.test:8080/:12:3)",
                "(anonymous) /:12:3",
            ),
            ("https://a.test/shop/?q=a/b:7", "shop:7"),
            ("https://a.test:8443", "/"),
            ("browser (CORS preflight)", "browser (CORS preflight)"),
            ("run", "run"),
        ] {
            assert_eq!(short_code(full), short);
        }
    }

    #[test]
    fn revealing_a_flow_pages_until_its_row_is_loaded() {
        let page = |h: &mut state::History, ids: &[i64], next: Option<i64>| {
            let req = h.poll().expect("a page request");
            let reply = pb::QueryFlowsReply {
                hidden: None,
                flows: ids
                    .iter()
                    .map(|&id| pb::FlowSummary {
                        id,
                        ..Default::default()
                    })
                    .collect(),
                next_after_id: next,
            };
            h.on_page(&req, reply);
        };
        let mut h = state::History::default();
        h.reset("", false);
        assert_eq!(reveal_step(&h, 5), Reveal::Wait);
        page(&mut h, &[30, 29, 28], Some(28));
        assert_eq!(reveal_step(&h, 5), Reveal::Page);
        assert_eq!(reveal_step(&h, 31), Reveal::Missing("the filter hides it"));
        h.want_more = true;
        let req = h.poll().expect("the next page");
        assert_eq!(reveal_step(&h, 5), Reveal::Wait);
        h.on_page(
            &req,
            pb::QueryFlowsReply {
                hidden: None,
                flows: vec![pb::FlowSummary {
                    id: 7,
                    ..Default::default()
                }],
                next_after_id: None,
            },
        );
        assert_eq!(reveal_step(&h, 5), Reveal::Missing("the filter hides it"));

        let mut old = state::History::default();
        old.reset("", true);
        page(&mut old, &[10, 11], Some(11));
        assert_eq!(reveal_step(&old, 9), Reveal::Missing("the filter hides it"));
        assert_eq!(reveal_step(&old, 50), Reveal::Page);
    }

    #[test]
    fn the_comment_limit_is_the_daemons() {
        assert_eq!(COMMENT_MAX, oxytalon_core::COMMENT_MAX);
        assert_eq!(HIGHLIGHTS, oxytalon_core::organizer::ORGANIZER_HIGHLIGHTS);
    }

    #[test]
    fn columns_save_as_keys_and_default_to_empty() {
        let defaults = shown_from(&[]);
        assert_eq!(keys_of(&defaults), Vec::<String>::new());
        let mut s = defaults.clone();
        let title = COLS.iter().position(|c| c.col == Col::Title).unwrap();
        let server = COLS.iter().position(|c| c.col == Col::Server).unwrap();
        s[title] = false;
        s[server] = true;
        let keys = keys_of(&s);
        assert!(keys.contains(&"server".to_string()) && !keys.contains(&"title".to_string()));
        assert_eq!(shown_from(&keys), s);
        // Keys are unique.
        let mut all: Vec<_> = COLS.iter().map(|c| c.key).collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), COLS.len());
    }

    #[test]
    fn a_header_column_is_removed_between_frames() {
        let mut ui = HistoryUi::new(&[], &["Server".into(), "X-Powered-By".into()], &[]);
        let before = ui.visible();
        // The menu only asks; the columns are untouched while the table
        // still walks this frame's list.
        ui.remove_header = Some(0);
        for &c in &before {
            let _ = (ui.width(c), ui.title(c));
        }
        assert!(ui.take_header_removal());
        assert_eq!(ui.header_cols, ["X-Powered-By"]);
        assert_eq!(ui.header_widths.len(), 1);
        assert_eq!(ui.visible().last(), Some(&ColRef::Header(0)));
        assert!(!ui.take_header_removal(), "applied once");
        // A stale index is ignored.
        ui.remove_header = Some(5);
        assert!(!ui.take_header_removal());
    }

    #[test]
    fn header_columns_and_row_filters() {
        assert_eq!(
            check_header_column(" req:Authorization ").unwrap(),
            "req:Authorization"
        );
        assert_eq!(check_header_column("X-Powered-By").unwrap(), "X-Powered-By");
        assert!(check_header_column("body:x").is_err());
        assert!(check_header_column("a b").is_err());
        assert!(check_header_column("").is_err());
        let f = pb::FlowSummary {
            scheme: "http".into(),
            host: "lab.test".into(),
            port: 8080,
            path: "/a \"b\"".into(),
            ..Default::default()
        };
        assert_eq!(host_clause(&f), r#"(host:"lab.test" AND port=8080)"#);
        assert_eq!(path_clause(&f), r#"path="/a \"b\"""#);
        assert_eq!(and_filter(" ", "x"), "x");
        assert_eq!(and_filter("a OR b", "x"), "(a OR b) AND x");
        let ui = HistoryUi::new(&[], &["Server".into(), "bad name".into()], &[]);
        assert_eq!(ui.header_cols, ["Server"]);
        let row = pb::FlowSummary {
            headers: [("Server".to_string(), "nginx".to_string())].into(),
            ..Default::default()
        };
        assert_eq!(ui.cell(&row, ColRef::Header(0)), "nginx");
        assert_eq!(ui.visible().last(), Some(&ColRef::Header(0)));
    }

    #[test]
    fn content_columns() {
        assert_eq!(extension("/a/app.min.js?x=1"), "js");
        assert_eq!(extension("/a/.hidden"), "");
        assert_eq!(extension("/a.b/c"), "");
        assert_eq!(params("/x?a=1&b=&&c"), 3);
        assert_eq!(params("/x"), 0);
        assert_eq!(mark_color("#ff8000"), Some(Color32::from_rgb(255, 128, 0)));
        assert_eq!(mark_color("red"), highlight_color("red"));
        assert_eq!(mark_color("#ff80"), None);
        let f = pb::FlowSummary {
            tls: true,
            request_body_len: 2048,
            title: Some("Login".into()),
            ..Default::default()
        };
        assert_eq!(cell(&f, Col::Tls), "✔");
        assert_eq!(cell(&f, Col::Title), "Login");
        assert_eq!(cell(&f, Col::ReqLength), state::size(2048));
    }
}
