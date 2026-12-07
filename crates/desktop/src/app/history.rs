//! History list extras: the columns to show (right-click the header),
//! highlights and comments on flows, copying a flow as its URL, a curl
//! command or raw text, and saving its raw bytes to a file.

use std::path::PathBuf;

use egui::{Color32, RichText};
use oxytalon_api::pb;

use super::organizer::{HIGHLIGHTS, highlight_color, swatch};
use super::{App, path_and_query};
use crate::client::FlowExport;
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
    Time,
    Duration,
    Ttfb,
    Origin,
    Component,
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
        Col::Component,
        "component",
        "Sent by",
        90.0,
        false,
        "Proxy, Replay, Fuzzer, scanner, crawl, macro...",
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
        Col::Time => state::clock(f.started_ms),
        Col::Duration => f.duration_ms.map(|d| d.to_string()).unwrap_or_default(),
        Col::Ttfb => f.ttfb_ms.map(|d| d.to_string()).unwrap_or_default(),
        Col::Origin => f.origin.clone(),
        Col::Component => opt(&f.component),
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
}

struct CommentForm {
    id: i64,
    text: String,
}

pub(super) struct HistoryUi {
    pub widths: Vec<f32>,
    pub shown: Vec<bool>,
    pub resize_from: f32,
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
}

impl HistoryUi {
    pub fn new(columns: &[String]) -> Self {
        HistoryUi {
            widths: COLS.iter().map(|c| c.width).collect(),
            shown: shown_from(columns),
            resize_from: 0.0,
            custom: Color32::from_rgb(120, 90, 200),
            comment: None,
            save: None,
            copy: None,
            unseen: 0,
            to_live_end: false,
        }
    }
}

impl App {
    /// The header's right-click menu: which columns to show.
    pub(super) fn history_columns_menu(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Columns").strong());
        let mut changed = false;
        egui::ScrollArea::vertical()
            .max_height(420.0)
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
    }

    /// The row menu's copy, save, highlight and comment entries.
    pub(super) fn history_row_menu(&mut self, ui: &mut egui::Ui, row: &pb::FlowSummary) {
        let id = row.id;
        if ui.button("Copy URL").clicked() {
            self.hist.copy = Some(flow_url(&row.scheme, &row.host, row.port, &row.target));
            ui.close();
        }
        if ui
            .button("Copy as curl command (bash)")
            .on_hover_text("Same method, URL, headers and body; Content-Length is left to curl")
            .clicked()
        {
            self.backend.flow_export(id, FlowExport::Curl);
            ui.close();
        }
        ui.menu_button("Copy raw", |ui| {
            if ui.button("Request").clicked() {
                self.backend.flow_export(id, FlowExport::CopyRequest);
                ui.close();
            }
            let has_response = row.status.is_some();
            if ui
                .add_enabled(has_response, egui::Button::new("Response"))
                .clicked()
            {
                self.backend.flow_export(id, FlowExport::CopyResponse);
                ui.close();
            }
        });
        if ui
            .button("Save raw to file…")
            .on_hover_text("The bytes as captured: request, response or both")
            .clicked()
        {
            let part = SavePart::Request;
            self.hist.save = Some(SaveForm {
                id,
                has_response: row.status.is_some(),
                part,
                path: save_path(id, part),
            });
            ui.close();
        }
        ui.separator();
        ui.menu_button("Highlight", |ui| {
            let cur = row.highlight.as_deref();
            ui.horizontal(|ui| {
                if swatch(ui, None, cur.is_none())
                    .on_hover_text("none")
                    .clicked()
                {
                    self.backend.mark_flows(vec![id], Some("none".into()), None);
                    ui.close();
                }
                for h in HIGHLIGHTS {
                    if swatch(ui, highlight_color(h), cur == Some(h))
                        .on_hover_text(h)
                        .clicked()
                    {
                        self.backend.mark_flows(vec![id], Some(h.into()), None);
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
                self.backend.mark_flows(vec![id], Some(custom), None);
                ui.close();
            }
        });
        let label = if row.comment.is_some() {
            "Edit comment…"
        } else {
            "Add comment…"
        };
        if ui.button(label).clicked() {
            self.hist.comment = Some(CommentForm {
                id,
                text: row.comment.clone().unwrap_or_default(),
            });
            ui.close();
        }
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
                ui.set_width(440.0);
                ui.heading(format!("Comment on #{}", form.id));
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
                let id = form.id;
                self.hist.comment = None;
                if let Some(text) = d {
                    self.backend.mark_flows(vec![id], None, Some(text));
                }
            }
        }
        if let Some(form) = &mut self.hist.save {
            let mut done: Option<bool> = None;
            let r = egui::Modal::new(egui::Id::unique("history-save")).show(ctx, |ui| {
                ui.set_width(460.0);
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
                    ui.add(egui::TextEdit::singleline(&mut form.path).desired_width(360.0));
                });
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
                let SaveForm { id, part, path, .. } = self.hist.save.take().expect("open");
                if save {
                    self.backend.flow_export(
                        id,
                        FlowExport::Save {
                            path: PathBuf::from(path.trim()),
                            request: part != SavePart::Response,
                            response: part != SavePart::Request,
                        },
                    );
                }
            }
        }
    }
}

/// Longest comment the daemon takes (`oxytalon_core::COMMENT_MAX`).
const COMMENT_MAX: usize = 4096;

fn save_path(id: i64, part: SavePart) -> String {
    crate::config::default_export_path(&format!("flow-{id}-{}.raw", part.file_suffix()))
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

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
