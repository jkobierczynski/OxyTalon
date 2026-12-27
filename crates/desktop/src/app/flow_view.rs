//! A flow's request and response as History, the Site map and the Fuzzer
//! show them: one view at a time per side (Pretty, Raw, Hex, gRPC for gRPC
//! bodies, and Render for responses), laid out in columns, rows or tabs,
//! with the Inspector beside them. Read-only; edits happen in Replay.
//! Right-click either side for the selection's (or the message's) menu;
//! what is selected shows, decoded, in the Inspector's Selection section.

use std::ops::Range;
use std::sync::mpsc::Receiver;

use egui::{Align, Layout, RichText, Sense, Vec2};
use oxytalon_api::pb;

use super::render_view::{RenderEnv, RenderView};
use super::{AMBER, decoded_message, decoding_label, message_bytes, pretty_json};
use crate::config::MessageLayout;
use crate::editor::{ByteEditor, MessageAction, Panes};
use crate::inspector::{self, Section};
use crate::selection;
use crate::state::VIEW_BYTES;
use oxytalon_codec::Codec;

/// A view mode of a detail pane. `Render` is response-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DetailMode {
    Pretty,
    Raw,
    Hex,
    Render,
    /// gRPC and gRPC-Web bodies decoded (`grpc_view.rs`).
    Grpc,
}

impl DetailMode {
    /// The tabs a pane offers: the response also has Render.
    fn for_side(response: bool) -> &'static [DetailMode] {
        if response {
            &[
                DetailMode::Pretty,
                DetailMode::Raw,
                DetailMode::Hex,
                DetailMode::Render,
            ]
        } else {
            &[DetailMode::Pretty, DetailMode::Raw, DetailMode::Hex]
        }
    }

    fn label(self) -> &'static str {
        match self {
            DetailMode::Pretty => "Pretty",
            DetailMode::Raw => "Raw",
            DetailMode::Hex => "Hex",
            DetailMode::Render => "Render",
            DetailMode::Grpc => "gRPC",
        }
    }

    fn hover(self) -> &'static str {
        match self {
            DetailMode::Pretty => {
                "The message with its body decoded (gzip, br, ... undone), JSON indented and minified JavaScript laid out in lines"
            }
            DetailMode::Raw => "The bytes as they were sent or received",
            DetailMode::Hex => "The bytes as they were sent or received, in hex",
            DetailMode::Render => {
                "The page as a browser draws it (offline and without scripts unless switched on), or as text"
            }
            DetailMode::Grpc => {
                "The gRPC messages decoded: JSON with a stored schema, numbered fields without one, and the call's status"
            }
        }
    }
}

/// What a pane's editor holds: flow, sent/original, capture window, mode.
type PaneKey = (i64, bool, u64, DetailMode);

/// One side (request or response) of the detail.
pub(super) struct DetailPane {
    pub mode: DetailMode,
    pub original: bool,
    pub view: ByteEditor,
    key: Option<PaneKey>,
    render: RenderView,
    grpc: super::grpc_view::GrpcPanel,
    /// The body shown is a script laid out for reading.
    beautified: bool,
    /// The daemon laying out a window that starts inside a script, and the
    /// head it goes under.
    window: Option<(Vec<u8>, LaidOut)>,
    /// Home (false) or End (true) asked for another window: where the cursor
    /// goes once that is shown.
    edge: Option<bool>,
    /// The message panes' tabs and the one shown.
    tabs: super::msg_panes::PaneTabs,
}

impl DetailPane {
    fn new(salt: &'static str, pane: crate::theme::MessagePane) -> Self {
        let mut view = ByteEditor::new(salt, true)
            .with_decoder_button()
            .with_pipes()
            .with_rules();
        view.panes = Panes::Text;
        view.pane = Some(pane);
        // Built once per view (at start and when a project opens).
        let tabs_salt: &'static str = Box::leak(format!("{salt}-pane").into_boxed_str());
        Self {
            mode: DetailMode::Pretty,
            original: false,
            view,
            key: None,
            render: RenderView::default(),
            grpc: Default::default(),
            beautified: false,
            window: None,
            edge: None,
            tabs: super::msg_panes::PaneTabs::new(tabs_salt),
        }
    }
}

/// What the Inspector shows: flow, window, sent/original of each side.
type InspectKey = (i64, u64, bool, bool);

/// The request and response of one flow, with the Inspector.
pub(super) struct FlowView {
    pub req: DetailPane,
    pub resp: DetailPane,
    /// The capture window both sides show (bytes from `offset`).
    pub offset: u64,
    /// In the tabs layout: the response is shown.
    show_response: bool,
    /// Show what sent the request in place of the response, for flows where
    /// that is known. Stays on from flow to flow.
    show_source: bool,
    source: super::sent_by::SentBy,
    inspector: Option<(InspectKey, Vec<Section>)>,
    /// The values the highlight rules extracted from a flow (its id), shown
    /// as the Inspector's first section.
    pub extracted: Option<(i64, Section)>,
    /// The Inspector's Selection section.
    selection: SelectionUi,
    /// The message panes of the flow shown.
    runs: super::msg_panes::PaneRuns,
}

/// What a frame of [`FlowView::show`] asks of its owner.
#[derive(Default)]
pub(super) struct Shown {
    /// Fetch the flow again from this offset.
    pub nav: Option<u64>,
    /// The layout, the Inspector or a Render switch changed: save the config.
    pub settings_changed: bool,
    /// A message action chosen in a side's right-click menu.
    pub action: Option<MessageAction>,
    /// The script that sent the request, to open elsewhere.
    pub code: Option<super::sent_by::OpenCode>,
}

impl FlowView {
    /// The text selected in the side last used.
    pub fn selected(&self) -> Option<&[u8]> {
        let (req, resp) = (self.req.view.selected(), self.resp.view.selected());
        if self.selection.response {
            resp.or(req)
        } else {
            req.or(resp)
        }
    }

    pub fn new(req_salt: &'static str, resp_salt: &'static str) -> Self {
        Self {
            req: DetailPane::new(req_salt, crate::theme::MessagePane::Request),
            resp: DetailPane::new(resp_salt, crate::theme::MessagePane::Response),
            offset: 0,
            show_response: false,
            show_source: false,
            source: Default::default(),
            inspector: None,
            extracted: None,
            selection: SelectionUi::default(),
            runs: Default::default(),
        }
    }

    /// The message actions both sides' right-click menus offer.
    pub fn set_actions(&mut self, actions: Vec<MessageAction>) {
        if self.req.view.actions != actions {
            self.req.view.actions.clone_from(&actions);
            self.resp.view.actions = actions;
        }
    }

    /// The highlight rules' values for flow `id`: one row per value, the
    /// rule as name and the part it came from as detail.
    pub fn set_extracted(&mut self, id: i64, values: &[pb::ExtractValue]) {
        let rows = values
            .iter()
            .map(|v| inspector::Row {
                name: v.rule.clone(),
                value: v.value.clone(),
                decoded: None,
                detail: (!v.part.is_empty()).then(|| v.part.clone()),
            })
            .collect();
        self.extracted = Some((
            id,
            Section {
                key: "extracted",
                title: "Extracted",
                rows,
                more: 0,
            },
        ));
    }

    /// Another flow: back to the start of its capture, the bytes as sent.
    pub fn select(&mut self) {
        self.offset = 0;
        self.req.original = false;
        self.resp.original = false;
        self.req.edge = None;
        self.resp.edge = None;
    }

    /// Search the flow shown for `s`: on one side when the match's side is
    /// known, else on both.
    pub fn find(&mut self, response: Option<bool>, s: &crate::find::Search) {
        for (side, pane) in [(false, &mut self.req), (true, &mut self.resp)] {
            if response.is_none_or(|r| r == side) {
                pane.view.set_search(s);
                if matches!(pane.mode, DetailMode::Render | DetailMode::Grpc) {
                    pane.mode = DetailMode::Pretty;
                }
            }
        }
        if let Some(r) = response {
            self.show_response = r;
            self.show_source &= !r;
        }
    }

    /// Draw the toolbar, the Inspector (unless hidden) and the two sides.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        f: &pb::Flow,
        layout: &mut MessageLayout,
        inspector_hidden: &mut bool,
        mut env: RenderEnv<'_>,
    ) -> Shown {
        let mut out = Shown::default();
        self.runs.poll(ui.ctx(), env.backend);
        self.runs
            .for_flow(env.backend, f.id, env.location, env.panes_gen);
        let (before_layout, before_hidden) = (*layout, *inspector_hidden);
        let before_render = (*env.scripts, *env.resources);
        ui.horizontal(|ui| {
            if *layout == MessageLayout::Tabs {
                let now = match (self.show_response, self.show_source && f.source.is_some()) {
                    (false, _) => 0,
                    (true, false) => 1,
                    (true, true) => 2,
                };
                let tabs = [("Request", ""), ("Response", ""), ("Sent by", SOURCE_HELP)];
                let n = if f.source.is_some() { 3 } else { 2 };
                for (i, (name, help)) in tabs.into_iter().enumerate().take(n) {
                    let mut r = ui.selectable_label(now == i, RichText::new(name).strong());
                    if !help.is_empty() {
                        r = r.on_hover_text(help);
                    }
                    if r.clicked() {
                        self.show_response = i > 0;
                        if i > 0 {
                            self.show_source = i == 2;
                        }
                    }
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let mut shown = !*inspector_hidden;
                ui.toggle_value(&mut shown, "Inspector")
                    .on_hover_text("Every value of the request and response in one list: query and body parameters, cookies, headers");
                *inspector_hidden = !shown;
                ui.separator();
                ui.selectable_value(layout, MessageLayout::Tabs, "Tabs")
                    .on_hover_text("One at a time: Request or Response");
                ui.selectable_value(layout, MessageLayout::Rows, "Rows")
                    .on_hover_text("Request above, response below");
                ui.selectable_value(layout, MessageLayout::Columns, "Columns")
                    .on_hover_text("Request left, response right");
                ui.label(RichText::new("Layout").weak());
            });
        });
        out.settings_changed = *layout != before_layout || *inspector_hidden != before_hidden;

        if !*inspector_hidden {
            let salt = self.req.view.salt();
            let extracted = self.extracted.take().filter(|(id, _)| *id == f.id);
            self.ensure_sections(f);
            self.selection
                .track([Some(&self.req.view), Some(&self.resp.view)]);
            let sections = self
                .inspector
                .as_ref()
                .map(|(_, s)| s.as_slice())
                .unwrap_or_default();
            let (selection, req, resp) = (&mut self.selection, &mut self.req, &mut self.resp);
            crate::panes::Pane::right("inspector")
                .resizable(true)
                .default_size(320.0)
                .min_size(160.0)
                .show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    inspector_ui(
                        ui,
                        salt,
                        sections,
                        extracted.as_ref().map(|(_, s)| s),
                        None,
                        |ui| selection.show(ui, salt, [Some(&mut req.view), Some(&mut resp.view)]),
                    );
                });
            if extracted.is_some() {
                self.extracted = extracted;
            }
        }

        let offset = self.offset;
        let nav = &mut out.nav;
        let code = &mut out.code;
        let runs = &self.runs;
        match *layout {
            MessageLayout::Columns => {
                // Request left, response right, split by a handle the
                // person drags (the width is kept while the app runs).
                crate::panes::Pane::left("flow-request-column")
                    .resizable(true)
                    .default_size(ui.available_width() * 0.5)
                    .min_size(160.0)
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        detail_pane(
                            ui,
                            &mut self.req,
                            Some(Title::Text("Request")),
                            f,
                            false,
                            offset,
                            nav,
                            &mut env,
                            runs,
                        );
                    });
                crate::panes::rest(ui, "flow-request-column", false, |ui| {
                    // The pane's margin, so both sides line up.
                    beside_pane(ui).show(ui, |ui| {
                        second_side(
                            ui,
                            &mut self.resp,
                            &mut self.source,
                            &mut self.show_source,
                            code,
                            f,
                            offset,
                            nav,
                            &mut env,
                            runs,
                        )
                    });
                });
            }
            MessageLayout::Rows => {
                crate::panes::Pane::top("flow-request")
                    .resizable(true)
                    .default_size(ui.available_height() * 0.5)
                    .min_size(60.0)
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        detail_pane(
                            ui,
                            &mut self.req,
                            Some(Title::Text("Request")),
                            f,
                            false,
                            offset,
                            nav,
                            &mut env,
                            runs,
                        );
                    });
                crate::panes::rest(ui, "flow-request", true, |ui| {
                    second_side(
                        ui,
                        &mut self.resp,
                        &mut self.source,
                        &mut self.show_source,
                        code,
                        f,
                        offset,
                        nav,
                        &mut env,
                        runs,
                    )
                });
            }
            MessageLayout::Tabs => {
                if self.show_response
                    && self.show_source
                    && let Some(source) = &f.source
                {
                    self.source.show(ui, f.id, source, &env, code);
                } else if self.show_response {
                    detail_pane(
                        ui,
                        &mut self.resp,
                        None,
                        f,
                        true,
                        offset,
                        nav,
                        &mut env,
                        runs,
                    );
                } else {
                    detail_pane(
                        ui,
                        &mut self.req,
                        None,
                        f,
                        false,
                        offset,
                        nav,
                        &mut env,
                        runs,
                    );
                }
            }
        }
        out.settings_changed |= (*env.scripts, *env.resources) != before_render;
        out.action = self.req.view.take_action().or(self.resp.view.take_action());
        out
    }

    /// The Inspector's sections for the sides as shown (sent or original),
    /// bodies decoded; computed once per flow and choice.
    fn ensure_sections(&mut self, f: &pb::Flow) {
        let key = (f.id, self.offset, self.req.original, self.resp.original);
        if self.inspector.as_ref().map(|(k, _)| *k) != Some(key) {
            let req = side(f, false, self.req.original).map(|m| message_bytes(&decoded_message(m)));
            let resp =
                side(f, true, self.resp.original).map(|m| message_bytes(&decoded_message(m)));
            let sections = inspector::inspect(req.as_deref(), resp.as_deref());
            self.inspector = Some((key, sections));
        }
    }
}

/// A frame with a side pane's margin, for the area drawn beside one so
/// that both line up.
pub(super) fn beside_pane(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::new().inner_margin(egui::Frame::side_top_panel(ui.style()).inner_margin)
}

/// The request or response of a flow, sent or (with `original`) as
/// received before a hook changed it.
fn side(f: &pb::Flow, response: bool, original: bool) -> Option<pb::FlowMessage> {
    match (response, original) {
        (false, false) => f.request.clone(),
        (false, true) => f.original_request.clone().or_else(|| f.request.clone()),
        (true, false) => f.response.clone(),
        (true, true) => f.original_response.clone().or_else(|| f.response.clone()),
    }
}

const SOURCE_HELP: &str = "Which code in the page sent this request: the call stack and the \
                           script around each call";

/// How a side is headed.
enum Title<'a> {
    Text(&'a str),
    /// The response, or what sent the request (true).
    Choice(&'a mut bool),
}

fn response_or_source(ui: &mut egui::Ui, source: &mut bool) {
    ui.selectable_value(source, false, RichText::new("Response").strong());
    ui.selectable_value(source, true, RichText::new("Sent by").strong())
        .on_hover_text(SOURCE_HELP);
}

/// The side beside or below the request: the response, or what sent the
/// request when that is known and chosen.
#[allow(clippy::too_many_arguments)]
fn second_side(
    ui: &mut egui::Ui,
    resp: &mut DetailPane,
    panel: &mut super::sent_by::SentBy,
    show_source: &mut bool,
    code: &mut Option<super::sent_by::OpenCode>,
    f: &pb::Flow,
    offset: u64,
    nav: &mut Option<u64>,
    env: &mut RenderEnv<'_>,
    runs: &super::msg_panes::PaneRuns,
) {
    let title = match &f.source {
        Some(source) if *show_source => {
            ui.horizontal(|ui| response_or_source(ui, show_source));
            panel.show(ui, f.id, source, env, code);
            return;
        }
        Some(_) => Title::Choice(show_source),
        None => Title::Text("Response"),
    };
    detail_pane(ui, resp, Some(title), f, true, offset, nav, env, runs);
}

/// One side of the detail: view tabs, sent/original, and the content as
/// pretty text, raw bytes, hex or (responses) rendered HTML. `offset` is the
/// shared capture window; the pane's navigation feeds back through `nav`.
#[allow(clippy::too_many_arguments)]
fn detail_pane(
    ui: &mut egui::Ui,
    pane: &mut DetailPane,
    title: Option<Title<'_>>,
    f: &pb::Flow,
    response: bool,
    offset: u64,
    nav: &mut Option<u64>,
    env: &mut RenderEnv<'_>,
    runs: &super::msg_panes::PaneRuns,
) {
    // The gRPC tab: for gRPC bodies, while the API module is on.
    let grpc = env.grpc
        && side(f, response, false)
            .and_then(|m| m.head)
            .is_some_and(|h| super::grpc_view::is_grpc(&h.data));
    if !grpc && pane.mode == DetailMode::Grpc {
        pane.mode = DetailMode::Pretty;
    }
    ui.horizontal_wrapped(|ui| {
        match title {
            Some(Title::Text(t)) => {
                ui.strong(t);
                ui.separator();
            }
            Some(Title::Choice(source)) => {
                response_or_source(ui, source);
                ui.separator();
            }
            None => {}
        }
        let custom = pane.tabs.selected.is_some();
        let grpc_mode = grpc.then_some(DetailMode::Grpc);
        for m in DetailMode::for_side(response).iter().copied().chain(grpc_mode) {
            if ui
                .selectable_label(!custom && pane.mode == m, m.label())
                .on_hover_text(m.hover())
                .clicked()
            {
                pane.mode = m;
                pane.tabs.selected = None;
            }
        }
        pane.tabs.tabs(ui, runs, response);
        ui.separator();
        ui.selectable_value(&mut pane.original, false, "Sent");
        ui.selectable_value(&mut pane.original, true, "Original")
            .on_hover_text("As received, before a hook (match and replace, intercept, an extension) changed it");
    });
    if pane.tabs.selected.is_some() {
        if pane.original {
            ui.label(RichText::new("message panes read the message as sent").weak());
        }
        if pane.tabs.show(ui, runs, response) {
            return;
        }
    }
    let Some(mut m) = side(f, response, pane.original) else {
        ui.label(
            RichText::new(if response {
                "No response."
            } else {
                "No request."
            })
            .weak(),
        );
        pane.key = None;
        return;
    };
    if pane.original {
        let unchanged = if response {
            f.original_response.is_none()
        } else {
            f.original_request.is_none()
        };
        if unchanged {
            ui.label(RichText::new("a hook did not change this side").weak());
        }
    }
    // The window these bytes are of, which is an older one until the daemon
    // has answered.
    let asked = offset;
    let offset = m.body.as_ref().map_or(asked, |b| b.offset);
    let parts = || [m.head.as_ref(), m.body.as_ref()].into_iter().flatten();
    let mut truncated = parts().any(|p| p.truncated || p.offset > 0);
    // The other side went on to a window this one is too short for: it keeps
    // what it shows.
    let mut key = (f.id, pane.original, offset, pane.mode);
    if offset > 0
        && parts().all(|p| p.data.is_empty())
        && let Some(shown) = pane.key
        && (f.id, pane.original, shown.2, pane.mode) == shown
    {
        key = shown;
        truncated = shown.2 > 0 || parts().any(|p| p.total_len > VIEW_BYTES as u64);
    }
    let offset = key.2;
    if m.body_capture_truncated {
        ui.label(
            RichText::new("⚠ the body was cut when it was captured: the stored body is incomplete")
                .color(AMBER)
                .strong(),
        );
    }
    if !m.trailers.is_empty() {
        let text = String::from_utf8_lossy(&m.trailers);
        let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
        egui::CollapsingHeader::new(format!("Trailers ({})", lines.len()))
            .id_salt(("trailers", response))
            .show(ui, |ui| {
                for l in &lines {
                    ui.label(RichText::new(*l).monospace());
                }
            })
            .header_response
            .on_hover_text(
                "HTTP/2 trailers: headers sent after the body (gRPC puts its status here)",
            );
    }
    if pane.mode == DetailMode::Pretty
        && let Some(d) = &m.decoding
    {
        ui.label(RichText::new(decoding_label(d)).color(if d.complete {
            ui.visuals().weak_text_color()
        } else {
            AMBER
        }));
    }
    if truncated && !matches!(pane.mode, DetailMode::Render | DetailMode::Grpc) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "⚠ showing bytes {offset}..{} (window {VIEW_BYTES})",
                    offset + VIEW_BYTES as u64
                ))
                .color(AMBER),
            );
            if ui.button("◀ previous").clicked() {
                *nav = Some(offset.saturating_sub(VIEW_BYTES as u64));
            }
            if ui.button("next ▶").clicked() {
                *nav = Some(offset + VIEW_BYTES as u64);
            }
        });
    }
    if pane.key != Some(key) {
        pane.view.panes = if pane.mode == DetailMode::Hex {
            Panes::Hex
        } else {
            Panes::Text
        };
        let script = pane.mode == DetailMode::Pretty && is_script(f, &m, response);
        let (bytes, beautified) = pane_bytes(&mut m, pane.mode, script && offset == 0);
        pane.view.set(bytes);
        pane.view.mid_message = offset > 0;
        pane.beautified = beautified;
        // The strings and comments around a later window are only known from
        // the whole script, which the daemon has.
        pane.window = (script && offset > 0 && response && minified(&m)).then(|| {
            let head = m.head.as_ref().map(|p| p.data.clone()).unwrap_or_default();
            let rx = env
                .backend
                .beautify_js(f.id, pane.original, offset, VIEW_BYTES);
            (head, rx)
        });
        pane.key = Some(key);
        if let Some(end) = pane.edge {
            pane.view.go_to_edge(end);
        }
    }
    if let Some((head, rx)) = &pane.window
        && let Ok(r) = rx.try_recv()
    {
        // On an error the window stays as received.
        if let Ok(text) = r
            && text.len() <= MAX_LAID_OUT
        {
            pane.view.set([head.as_slice(), text.as_bytes()].concat());
            pane.beautified = true;
            if let Some(end) = pane.edge {
                pane.view.go_to_edge(end);
            }
        }
        pane.window = None;
    }
    if pane.beautified && pane.mode == DetailMode::Pretty {
        ui.label(RichText::new("JavaScript beautified for reading (Raw has it as sent)").weak());
    }
    match pane.mode {
        DetailMode::Render => {
            let decoded = decoded_message(m);
            pane.render
                .show(ui, f, &decoded, pane.original, offset, env.reborrow());
        }
        DetailMode::Grpc => {
            if pane.original {
                ui.label(RichText::new("decoded as sent (the stored flow)").weak());
            }
            pane.grpc.show(ui, env.backend, f.id, response);
        }
        _ => {
            // Once the window asked for is here, the keys are done.
            if asked == offset && pane.window.is_none() {
                pane.edge = None;
            }
            pane.view.show(ui);
            if let Some(end) = pane.view.take_edge() {
                let to = if end { last_window(&m, pane.mode) } else { 0 };
                if to != offset {
                    pane.edge = Some(end);
                    *nav = Some(to);
                }
            }
        }
    }
}

/// Where the last window of a message starts, in the bytes `mode` shows.
fn last_window(m: &pb::FlowMessage, mode: DetailMode) -> u64 {
    let body = match mode {
        DetailMode::Pretty if m.decoding.is_some() => m.decoded_body.as_ref().or(m.body.as_ref()),
        _ => m.body.as_ref(),
    };
    let len = [m.head.as_ref(), body]
        .into_iter()
        .flatten()
        .map(|p| p.total_len)
        .max();
    len.unwrap_or(0).saturating_sub(1) / VIEW_BYTES as u64 * VIEW_BYTES as u64
}

/// The daemon's answer to `Backend::beautify_js`.
type LaidOut = Receiver<Result<String, String>>;

/// Most text one window of a laid-out script may make; more would only be
/// slow to draw.
const MAX_LAID_OUT: usize = 4 * VIEW_BYTES as usize;

/// Whether a message's body is JavaScript: by its content type, or by the
/// name of the file when the type says nothing.
fn is_script(f: &pb::Flow, m: &pb::FlowMessage, response: bool) -> bool {
    use super::grpc_view::{call_path, header_value};
    let head = m.head.as_ref().map_or(&b""[..], |p| &p.data);
    let ct = header_value(head, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    match ct.split(';').next().unwrap_or("").trim() {
        "" | "text/plain" | "application/octet-stream" => {
            let path = f
                .request
                .as_ref()
                .and_then(|r| r.head.as_ref())
                .and_then(|h| call_path(&h.data));
            response && path.is_some_and(|p| [".js", ".mjs", ".cjs"].iter().any(|e| p.ends_with(e)))
        }
        t => ["javascript", "ecmascript", "jscript"]
            .iter()
            .any(|s| t.contains(s)),
    }
}

/// Whether a decoded message's body is minified script. A body still
/// compressed is not.
fn minified(m: &pb::FlowMessage) -> bool {
    m.decoding.as_ref().is_none_or(|d| d.remaining.is_empty())
        && m.body
            .as_ref()
            .is_some_and(|p| oxytalon_codec::beautify::looks_minified(&p.data))
}

/// The bytes a detail pane shows in its current mode. `Pretty` is the
/// decoded message with a JSON body pretty-printed, and with `script` a
/// minified script laid out in lines (then the second value is true); `Raw`
/// and `Hex` show the stored bytes.
fn pane_bytes(m: &mut pb::FlowMessage, mode: DetailMode, script: bool) -> (Vec<u8>, bool) {
    match mode {
        DetailMode::Pretty => {
            let decoded = decoded_message(std::mem::take(m));
            *m = decoded;
            // The head as it is, a JSON body indented.
            let mut bytes = m.head.as_ref().map(|p| p.data.clone()).unwrap_or_default();
            let body = m
                .body
                .as_ref()
                .map(|p| p.data.as_slice())
                .unwrap_or_default();
            if let Some(pretty) = pretty_json(body) {
                bytes.extend_from_slice(pretty.as_bytes());
            } else if script && minified(m) {
                bytes.extend(oxytalon_codec::beautify::beautify(body).bytes);
                return (bytes, true);
            } else {
                bytes.extend_from_slice(body);
            }
            (bytes, false)
        }
        _ => (message_bytes(m), false),
    }
}

/// The Inspector beside editable messages (Intercept's held message,
/// Replay's request and response): the same sections and Selection
/// section as the flow detail's, read from the editors' bytes as they are
/// now, so an edit shows at once. A body is read with its chunked framing
/// and content codings undone.
#[derive(Default)]
pub(super) struct EditorInspector {
    /// The sections and what they were read from (each side's generation).
    sections: Option<([Option<u64>; 2], Vec<Section>)>,
    selection: SelectionUi,
    edit: Option<ValueEdit>,
}

/// A value being changed in the Inspector.
struct ValueEdit {
    section: &'static str,
    row: usize,
    name: String,
    text: String,
    /// Why the message did not take it.
    error: Option<String>,
    /// Just opened: the field takes the focus, its text selected.
    fresh: bool,
}

/// What the rows need to change a value: the change under way, the sides
/// that can be edited (request, response), and whether the text is to be
/// put into the message now.
struct Editing<'a> {
    edit: &'a mut Option<ValueEdit>,
    sides: [bool; 2],
    put: bool,
}

impl Editing<'_> {
    fn allows(&self, section: &str, name: &str) -> bool {
        self.sides[usize::from(section.starts_with("resp"))]
            && crate::inspector_edit::editable(section, name)
    }

    fn at(&self, section: &str, row: usize) -> bool {
        let e = self.edit.as_ref();
        e.is_some_and(|e| e.section == section && e.row == row)
    }

    /// The field in the value's place, with its error under it.
    fn field(&mut self, ui: &mut egui::Ui) {
        let Some(e) = self.edit.as_mut() else { return };
        let mut cancel = false;
        ui.vertical(|ui| {
            // Several lines (a multipart field, JSON text): Enter is text.
            let lines = e.text.lines().count();
            let field = if lines > 1 {
                egui::TextEdit::multiline(&mut e.text).desired_rows(lines.min(8))
            } else {
                egui::TextEdit::singleline(&mut e.text)
            };
            let mut out = field
                .id_salt("inspector-value")
                .font(crate::fonts::code(12.0))
                .desired_width(ui.available_width())
                .show(ui);
            if std::mem::take(&mut e.fresh) {
                out.response.request_focus();
                let end = egui::text::CCursor::new(e.text.chars().count());
                let all = egui::text::CCursorRange::two(egui::text::CCursor::new(0), end);
                out.state.cursor.set_char_range(Some(all));
                out.state.store(ui.ctx(), out.response.id);
            }
            if out.response.lost_focus() {
                let (enter, esc) = ui.input(|i| {
                    (
                        i.key_pressed(egui::Key::Enter),
                        i.key_pressed(egui::Key::Escape),
                    )
                });
                self.put |= enter && lines <= 1;
                cancel = esc;
            }
            ui.horizontal(|ui| {
                let set = ui.small_button("Set");
                self.put |= set
                    .on_hover_text("Encode it again and put it into the message")
                    .clicked();
                cancel |= ui.small_button("Cancel").clicked();
            });
            if let Some(why) = &e.error {
                ui.label(RichText::new(why).small().color(super::AMBER));
            }
        });
        if cancel {
            *self.edit = None;
        }
    }
}

impl EditorInspector {
    /// Draw the Inspector as a resizable pane on the right of `ui`, keyed
    /// by `salt`. `request` and `response` are the editors shown (either
    /// may be missing: a held response has no request). Values of an
    /// editable message can be changed; `plain_body` says that its body is
    /// shown decoded, whatever its head says. Returns the message as it was
    /// before a change made here.
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        salt: &'static str,
        mut request: Option<&mut ByteEditor>,
        mut response: Option<&mut ByteEditor>,
        plain_body: bool,
    ) -> Option<Vec<u8>> {
        let key = [
            request.as_ref().map(|e| e.generation()),
            response.as_ref().map(|e| e.generation()),
        ];
        if self.sections.as_ref().map(|(k, _)| *k) != Some(key) {
            // The rows may be others now.
            self.edit = None;
            let req = request.as_ref().map(|e| decoded_raw(e.bytes()));
            let resp = response.as_ref().map(|e| decoded_raw(e.bytes()));
            self.sections = Some((key, inspector::inspect(req.as_deref(), resp.as_deref())));
        }
        self.selection
            .track([request.as_deref(), response.as_deref()]);
        let sections = self
            .sections
            .as_ref()
            .map(|(_, s)| s.as_slice())
            .unwrap_or_default();
        // Nothing to read yet (a held message still loading): no sections,
        // so they are not drawn closed and remembered that way.
        let empty = [&request, &response]
            .iter()
            .all(|e| e.as_ref().is_none_or(|e| e.bytes().is_empty()));
        let sections = if empty { &[][..] } else { sections };
        let selection = &mut self.selection;
        let editable = |e: &Option<&mut ByteEditor>| e.as_ref().is_some_and(|e| !e.is_read_only());
        let mut editing = Editing {
            sides: [editable(&request), editable(&response)],
            edit: &mut self.edit,
            put: false,
        };
        crate::panes::Pane::right(salt)
            .resizable(true)
            .default_size(320.0)
            .min_size(160.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                let sides = [request.as_deref_mut(), response.as_deref_mut()];
                inspector_ui(ui, salt, sections, None, Some(&mut editing), |ui| {
                    selection.show(ui, salt, sides)
                });
            });
        if !editing.put {
            return None;
        }
        let e = self.edit.as_mut()?;
        let editor = match e.section.starts_with("resp") {
            true => response?,
            false => request?,
        };
        let before = editor.bytes().to_vec();
        match crate::inspector_edit::set(&before, e.section, e.row, &e.name, &e.text, plain_body) {
            Ok(edited) => {
                editor.apply(edited);
                self.edit = None;
                Some(before)
            }
            Err(why) => {
                e.error = Some(why);
                e.fresh = true;
                None
            }
        }
    }
}

/// A message as the Inspector reads it: the head as it is and the body
/// with chunked framing and content codings undone (when they can be).
fn decoded_raw(raw: &[u8]) -> Vec<u8> {
    let split = find(raw, b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| find(raw, b"\n\n").map(|i| i + 2));
    let Some(at) = split else {
        return raw.to_vec();
    };
    let (head, body) = raw.split_at(at);
    let limits = oxytalon_http::decode::DecodeLimits::default();
    let d = oxytalon_http::decode::decode_message(head, body, false, &limits);
    [head, &d.body[..]].concat()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The Inspector: one collapsible section per kind of value, a name and a
/// value per row. A value shows URL-decoded when it was encoded; hovering
/// shows it whole, clicking copies it, right-click offers more.
fn inspector_ui(
    ui: &mut egui::Ui,
    salt: &'static str,
    sections: &[Section],
    extracted: Option<&Section>,
    mut editing: Option<&mut Editing>,
    selection: impl FnOnce(&mut egui::Ui),
) {
    ui.strong("Inspector");
    egui::ScrollArea::vertical()
        .id_salt(("inspector", salt))
        .auto_shrink(false)
        .show(ui, |ui| {
            selection(ui);
            for s in extracted.into_iter().chain(sections) {
                let n = s.rows.len() + s.more;
                let title = RichText::new(format!("{}  {n}", s.title));
                egui::CollapsingHeader::new(if n == 0 { title.weak() } else { title })
                    // Empty and filled are kept apart, so a section that was
                    // empty (closed) opens once it has rows.
                    .id_salt(("inspector", salt, s.key, n > 0))
                    .default_open(n > 0 && !s.key.ends_with("headers"))
                    .show(ui, |ui| section_rows(ui, s, editing.as_deref_mut()));
            }
        });
}

fn section_rows(ui: &mut egui::Ui, s: &Section, mut editing: Option<&mut Editing>) {
    if s.rows.is_empty() {
        ui.label(RichText::new("none").weak());
        return;
    }
    let width = ui.available_width();
    let name_w = (width * 0.38).max(crate::panes::z(60.0));
    let row_h = crate::panes::z(18.0);
    for (i, r) in s.rows.iter().enumerate() {
        let can = editing.as_ref().is_some_and(|e| e.allows(s.key, &r.name));
        let shown = r.decoded.as_deref().unwrap_or(&r.value);
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(
                Vec2::new(name_w, row_h),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_width(name_w);
                    ui.add(egui::Label::new(RichText::new(&r.name).weak()).truncate())
                        .on_hover_text(&r.name);
                },
            );
            if let Some(e) = editing.as_deref_mut()
                && e.at(s.key, i)
            {
                return e.field(ui);
            }
            let mut text = RichText::new(one_line(shown)).monospace();
            if r.decoded.is_some() {
                text = text.italics();
            }
            let resp = ui
                .add(egui::Label::new(text).truncate().sense(Sense::click()))
                .on_hover_ui(|ui| {
                    ui.set_max_width(crate::panes::z(480.0));
                    ui.label(RichText::new(&r.name).strong());
                    ui.label(RichText::new(cut(&r.value)).monospace());
                    if let Some(d) = &r.decoded {
                        ui.label(RichText::new("decoded").weak());
                        ui.label(RichText::new(cut(d)).monospace());
                    }
                    if let Some(d) = &r.detail {
                        ui.label(RichText::new(cut(d)).weak());
                    }
                    ui.label(
                        RichText::new(if can {
                            "click: change it · right-click: copy"
                        } else {
                            "click: copy value · right-click: more"
                        })
                        .weak()
                        .small(),
                    );
                });
            if resp.clicked() && !can {
                ui.ctx().copy_text(r.value.clone());
            }
            let mut change = resp.clicked() && can;
            resp.context_menu(|ui| {
                change |= can && ui.button("Change value").clicked();
                if ui.button("Copy value").clicked() {
                    ui.ctx().copy_text(r.value.clone());
                }
                if let Some(d) = &r.decoded
                    && ui.button("Copy decoded value").clicked()
                {
                    ui.ctx().copy_text(d.clone());
                }
                if ui.button("Copy name").clicked() {
                    ui.ctx().copy_text(r.name.clone());
                }
            });
            if change && let Some(e) = editing.as_deref_mut() {
                *e.edit = Some(ValueEdit {
                    section: s.key,
                    row: i,
                    name: r.name.clone(),
                    text: shown.to_string(),
                    error: None,
                    fresh: true,
                });
            }
        });
        if let Some(d) = &r.detail {
            ui.horizontal(|ui| {
                ui.add_space(name_w + ui.spacing().item_spacing.x);
                ui.add(egui::Label::new(RichText::new(one_line(d)).weak().small()).truncate());
            });
        }
    }
    if s.more > 0 {
        ui.label(RichText::new(format!("{} more not shown", s.more)).weak());
    }
}

/// Most selected bytes the Selection section decodes.
const SELECTION_MAX: usize = 4 * 1024 * 1024;
/// Characters a text box shows before "See more".
const PREVIEW_CHARS: usize = 600;
/// Characters it shows after.
const FULL_CHARS: usize = 64 * 1024;

/// What the Selection section shows for one selection and decoding choice.
struct Selected {
    len: usize,
    /// The selected bytes as text (or hex when they are binary).
    text: String,
    text_is_text: bool,
    /// The encoding guessed for the selection.
    guessed: Option<Codec>,
    /// The decoding used: the person's pick, else the guess.
    codec: Option<Codec>,
    /// The decoded bytes, or why they could not be decoded.
    decoded: Option<Result<Vec<u8>, String>>,
    decoded_text: Option<(String, bool)>,
}

/// What a [`Selected`] was computed for: side, range, the side's content
/// (its editor's generation) and the decoding picked.
type SelKey = (bool, Range<usize>, u64, Option<Codec>);

/// The Inspector's **Selection** section, like Burp's: the bytes selected
/// in the request or response (the side selected last), and them decoded
/// from URL encoding, HTML, Base64 and more (guessed, or picked).
#[derive(Default)]
struct SelectionUi {
    /// The response's selection is shown (else the request's).
    response: bool,
    /// Each side's selection last frame, to tell which changed.
    last: [Range<usize>; 2],
    /// The decoding picked; `None` follows the guess.
    pick: Option<Codec>,
    more_text: bool,
    more_decoded: bool,
    cache: Option<(SelKey, Selected)>,
}

impl SelectionUi {
    /// Follow the side whose selection changed last to a non-empty one.
    /// The sides are the request and the response editor (either may be
    /// missing).
    fn track(&mut self, sides: [Option<&ByteEditor>; 2]) {
        let now = sides.map(|e| e.map(|e| e.selection()).unwrap_or(0..0));
        for (i, r) in now.iter().enumerate() {
            if *r != self.last[i] {
                if !r.is_empty() {
                    self.response = i == 1;
                }
                self.pick = None;
                self.more_text = false;
                self.more_decoded = false;
            }
        }
        if sides[usize::from(self.response)].is_none() {
            self.response = sides[0].is_none();
        }
        self.last = now;
    }

    fn show(&mut self, ui: &mut egui::Ui, salt: &'static str, sides: [Option<&mut ByteEditor>; 2]) {
        let [req, resp] = sides;
        let Some(pane) = (if self.response { resp } else { req }) else {
            return;
        };
        let Some(bytes) = pane.selected() else {
            return;
        };
        let key: SelKey = (
            self.response,
            pane.selection(),
            pane.generation(),
            self.pick,
        );
        if self.cache.as_ref().map(|(k, _)| k) != Some(&key) {
            self.cache = Some((key, selected(bytes, self.pick)));
        }
        let Some((_, sel)) = &self.cache else { return };
        let n = sel.len;
        let mut send_to_decoder = false;
        let mut pick = self.pick;
        egui::CollapsingHeader::new(RichText::new(format!("Selection  {n} (0x{n:x})")).strong())
            .id_salt(("inspector", salt, "selection"))
            .default_open(true)
            .show(ui, |ui| {
                ui.label(
                    RichText::new(if self.response {
                        "Selected in the response"
                    } else {
                        "Selected in the request"
                    })
                    .weak()
                    .small(),
                );
                ui.label(
                    RichText::new(if sel.text_is_text {
                        "Selected text"
                    } else {
                        "Selected bytes (hex)"
                    })
                    .strong(),
                );
                text_box(ui, &sel.text, &mut self.more_text);
                ui.add_space(crate::panes::z(4.0));
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Decoded from:").strong());
                    let current = match (self.pick, sel.codec) {
                        (None, Some(c)) => format!("{} (guessed)", selection::decoding_label(c)),
                        (None, None) => "nothing recognised".to_string(),
                        (Some(c), _) => selection::decoding_label(c).to_string(),
                    };
                    egui::ComboBox::from_id_salt(("inspector", salt, "decode-as"))
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            let auto = match sel.guessed {
                                Some(c) => format!("Guess ({})", selection::decoding_label(c)),
                                None => "Guess".to_string(),
                            };
                            ui.selectable_value(&mut pick, None, auto);
                            for c in selection::DECODINGS {
                                ui.selectable_value(
                                    &mut pick,
                                    Some(c),
                                    selection::decoding_label(c),
                                );
                            }
                        });
                });
                match (&sel.decoded, &sel.decoded_text) {
                    (Some(Ok(_)), Some((text, is_text))) => {
                        if !is_text {
                            ui.label(RichText::new("binary: shown as hex").weak().small());
                        }
                        text_box(ui, text, &mut self.more_decoded);
                    }
                    (Some(Err(e)), _) => {
                        ui.label(RichText::new(e).weak());
                    }
                    _ => {
                        ui.label(
                            RichText::new("Not recognised as encoded: pick a decoding above.")
                                .weak(),
                        );
                    }
                }
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button("Copy")
                        .on_hover_text("The selected bytes, as text")
                        .clicked()
                    {
                        ui.ctx()
                            .copy_text(crate::bytes::lossy(pane.selected().unwrap_or_default()));
                    }
                    if let Some(Ok(d)) = &sel.decoded
                        && ui.button("Copy decoded").clicked()
                    {
                        ui.ctx().copy_text(crate::bytes::lossy(d));
                    }
                    if pane.decoder_button
                        && ui
                            .button("→ Decoder")
                            .on_hover_text("Open the selection in the Decoder, for more steps")
                            .clicked()
                    {
                        send_to_decoder = true;
                    }
                });
            });
        ui.separator();
        if pick != self.pick {
            self.pick = pick;
            self.more_decoded = false;
        }
        if send_to_decoder {
            pane.send_to_decoder();
        }
    }
}

/// Text in a framed box, cut at [`PREVIEW_CHARS`] with "See more".
fn text_box(ui: &mut egui::Ui, text: &str, more: &mut bool) {
    let limit = if *more { FULL_CHARS } else { PREVIEW_CHARS };
    let total = text.chars().count();
    let mut shown: String = text.chars().take(limit).collect();
    if total > limit {
        shown.push_str(" …");
    }
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::ScrollArea::vertical()
            .id_salt(ui.next_auto_id())
            .max_height(crate::panes::z(if *more { 400.0 } else { 160.0 }))
            .show(ui, |ui| {
                ui.add(
                    egui::Label::new(RichText::new(shown).monospace())
                        .wrap_mode(egui::TextWrapMode::Wrap)
                        .selectable(true),
                );
            });
        if total > PREVIEW_CHARS {
            let label = if *more {
                "See less ▴"
            } else {
                "See more ▾"
            };
            if ui.small_button(label).clicked() {
                *more = !*more;
            }
        }
    });
}

/// The Selection section's content for `bytes`, decoded from `pick` (or
/// the guess).
fn selected(bytes: &[u8], pick: Option<Codec>) -> Selected {
    let (text, text_is_text) = selection::shown(&bytes[..bytes.len().min(FULL_CHARS)]);
    let src = &bytes[..bytes.len().min(SELECTION_MAX)];
    let guessed = selection::guess(src);
    let codec = pick.or(guessed);
    let decoded = codec.map(|c| selection::decode(c, src));
    let decoded_text = match &decoded {
        Some(Ok(d)) => Some(selection::shown(&d[..d.len().min(FULL_CHARS)])),
        _ => None,
    };
    Selected {
        len: bytes.len(),
        text,
        text_is_text,
        guessed,
        codec,
        decoded,
        decoded_text,
    }
}

/// Control characters as spaces, so a value stays on one row.
fn one_line(s: &str) -> String {
    s.chars()
        .take(400)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// At most 4000 characters, for a hover.
fn cut(s: &str) -> String {
    let mut out: String = s.chars().take(4000).collect();
    if out.len() < s.len() {
        out.push_str(" …");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(b: &[u8]) -> Option<pb::Part> {
        Some(pb::Part {
            data: b.to_vec(),
            ..Default::default()
        })
    }

    #[test]
    fn the_last_window_is_of_the_bytes_shown() {
        let w = VIEW_BYTES as u64;
        let of = |n: u64| {
            Some(pb::Part {
                total_len: n,
                ..Default::default()
            })
        };
        let mut m = pb::FlowMessage {
            head: of(200),
            body: of(2 * w),
            ..Default::default()
        };
        assert_eq!(last_window(&m, DetailMode::Raw), w);
        // Decoded, the body is longer.
        m.decoded_body = of(3 * w + 1);
        m.decoding = Some(pb::Decoding::default());
        assert_eq!(last_window(&m, DetailMode::Pretty), 3 * w);
        assert_eq!(last_window(&m, DetailMode::Raw), w);
        assert_eq!(last_window(&pb::FlowMessage::default(), DetailMode::Raw), 0);
    }

    #[test]
    fn a_value_is_changed_in_the_inspector_of_an_editable_message() {
        let ctx = egui::Context::default();
        let mut req = ByteEditor::new("m", false);
        req.set(b"GET /?q=a%20b HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec());
        let mut insp = EditorInspector::default();
        let frame = |insp: &mut EditorInspector, req: &mut ByteEditor, events| {
            let input = egui::RawInput {
                events,
                ..Default::default()
            };
            let mut before = None;
            let mut out = ctx.run_ui(input, |ui| {
                before = insp.show(ui, "t", Some(req), None, false);
            });
            out.textures_delta.clear();
            before
        };
        frame(&mut insp, &mut req, vec![]);
        insp.edit = Some(ValueEdit {
            section: "req.query",
            row: 0,
            name: "q".into(),
            text: "a b&c".into(),
            error: None,
            fresh: true,
        });
        // The field takes the focus, then Enter puts the value in.
        frame(&mut insp, &mut req, vec![]);
        frame(&mut insp, &mut req, vec![]);
        let enter = egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let before = frame(&mut insp, &mut req, vec![enter]);
        assert!(before.is_some_and(|b| b.starts_with(b"GET /?q=a%20b ")));
        assert!(
            req.bytes().starts_with(b"GET /?q=a%20b%26c "),
            "{}",
            String::from_utf8_lossy(req.bytes())
        );
        assert!(insp.edit.is_none());
        // Another message: a change under way is dropped.
        insp.edit = Some(ValueEdit {
            section: "req.query",
            row: 0,
            name: "q".into(),
            text: "x".into(),
            error: None,
            fresh: false,
        });
        req.set(b"GET /?z=1 HTTP/1.1\r\n\r\n".to_vec());
        frame(&mut insp, &mut req, vec![]);
        assert!(insp.edit.is_none());
    }

    #[test]
    fn pretty_indents_a_json_body_under_the_head_and_raw_keeps_the_bytes() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        let msg = pb::FlowMessage {
            head: part(head),
            body: part(br#"{"a":1,"b":[true]}"#),
            ..Default::default()
        };
        let pretty = pane_bytes(&mut msg.clone(), DetailMode::Pretty, false).0;
        let text = String::from_utf8(pretty).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(
            text.ends_with("{\n  \"a\": 1,\n  \"b\": [\n    true\n  ]\n}"),
            "{text}"
        );
        for mode in [DetailMode::Raw, DetailMode::Hex] {
            let raw = pane_bytes(&mut msg.clone(), mode, true).0;
            assert_eq!(raw, [&head[..], br#"{"a":1,"b":[true]}"#].concat());
        }
        // Not JSON: the body stays as it is.
        let html = pb::FlowMessage {
            head: part(head),
            body: part(b"{not json"),
            ..Default::default()
        };
        let shown = pane_bytes(&mut html.clone(), DetailMode::Pretty, false).0;
        assert!(shown.ends_with(b"{not json"));
    }

    #[test]
    fn pretty_lays_out_minified_script_and_leaves_the_rest() {
        let flow = |path: &str, ct: &str, body: &[u8]| pb::Flow {
            request: Some(pb::FlowMessage {
                head: part(format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes()),
                ..Default::default()
            }),
            response: Some(pb::FlowMessage {
                head: part(format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n\r\n").as_bytes()),
                body: part(body),
                ..Default::default()
            }),
            ..Default::default()
        };
        let show = |f: &pb::Flow| {
            let mut m = f.response.clone().unwrap();
            let script = is_script(f, &m, true);
            let (b, laid_out) = pane_bytes(&mut m, DetailMode::Pretty, script);
            let text = String::from_utf8(b).unwrap();
            (text.split_once("\r\n\r\n").unwrap().1.to_string(), laid_out)
        };
        let min = b"function f(){return 1}f();";
        let want = ("function f() {\n  return 1\n}\nf();".to_string(), true);
        assert_eq!(
            show(&flow("/a", "application/javascript; charset=utf-8", min)),
            want
        );
        assert_eq!(show(&flow("/a.js?v=1", "text/plain", min)), want);
        let as_is = (String::from_utf8_lossy(min).into_owned(), false);
        assert_eq!(show(&flow("/a", "text/plain", min)), as_is);
        assert_eq!(show(&flow("/a.js", "text/html", min)), as_is);
        // A script somebody laid out keeps its own form.
        let own = "var a = 1\nif (a) { b() }\n";
        assert_eq!(
            show(&flow("/a.js", "text/javascript", own.as_bytes())),
            (own.to_string(), false)
        );
        // Still compressed: not text to lay out.
        let mut f = flow("/a.js", "text/javascript", min);
        f.response.as_mut().unwrap().decoding = Some(pb::Decoding {
            remaining: vec!["br".into()],
            ..Default::default()
        });
        assert_eq!(show(&f), as_is);
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn editors_are_inspected_with_their_bodies_decoded() {
        // A chunked form body: its parameters are read once the framing is undone.
        let raw = b"POST /a?x=1 HTTP/1.1\r\nHost: h\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nCookie: s=2\r\n\r\n3\r\ny=3\r\n0\r\n\r\n";
        let d = decoded_raw(raw);
        assert!(
            d.ends_with(b"\r\n\r\ny=3"),
            "{}",
            String::from_utf8_lossy(&d)
        );
        let sections = inspector::inspect(Some(&d), None);
        let rows = |key: &str| -> Vec<(String, String)> {
            sections
                .iter()
                .find(|s| s.key == key)
                .unwrap()
                .rows
                .iter()
                .map(|r| (r.name.clone(), r.value.clone()))
                .collect()
        };
        assert_eq!(rows("req.query"), [("x".to_string(), "1".to_string())]);
        assert_eq!(rows("req.body"), [("y".to_string(), "3".to_string())]);
        assert_eq!(rows("req.cookies"), [("s".to_string(), "2".to_string())]);
        // No blank line yet: the bytes as they are.
        assert_eq!(
            decoded_raw(b"GET / HTTP/1.1\r\nHost"),
            b"GET / HTTP/1.1\r\nHost"
        );
    }

    #[test]
    fn the_selection_follows_the_editor_selected_last() {
        let mut req = ByteEditor::new("t-req", false);
        req.set(b"GET /?a=YWJj HTTP/1.1\r\n\r\n".to_vec());
        let mut resp = ByteEditor::new("t-resp", true);
        resp.set(b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec());
        let mut sel = SelectionUi::default();
        req.select(8..12);
        sel.track([Some(&req), Some(&resp)]);
        assert!(!sel.response);
        resp.select(19..21);
        sel.track([Some(&req), Some(&resp)]);
        assert!(sel.response);
        // A held response alone: its side is shown.
        let mut alone = SelectionUi::default();
        alone.track([None, Some(&resp)]);
        assert!(alone.response);
        let mut only_req = SelectionUi {
            response: true,
            ..Default::default()
        };
        only_req.track([Some(&req), None]);
        assert!(!only_req.response);
    }

    #[test]
    fn the_selection_is_decoded_from_the_guess_or_the_pick() {
        let s = selected(b"%2Cnull%2C%5B%22CQu", None);
        assert_eq!(s.len, 19);
        assert_eq!(s.guessed, Some(Codec::Url));
        assert_eq!(s.decoded_text.unwrap().0, ",null,[\"CQu");
        // Picked: Base64 of the same bytes does not decode, and says so.
        let s = selected(b"%2Cnull", Some(Codec::Base64));
        assert!(matches!(s.decoded, Some(Err(_))));
        // Plain text: nothing guessed, nothing decoded.
        let s = selected(b"hello", None);
        assert_eq!((s.guessed, s.decoded.is_none()), (None, true));
        assert_eq!(s.text, "hello");
    }
}

#[cfg(test)]
mod json_tests {
    use super::super::pretty_json;

    #[test]
    fn indenting_keeps_key_order_and_exact_values() {
        let src = r#" {"z":1.50,"a":{"s":"x\"y,{[:"},"e":[],"o":{},"n":[1e3, -0, null]} "#;
        let out = pretty_json(src.as_bytes()).unwrap();
        assert_eq!(
            out,
            "{\n  \"z\": 1.50,\n  \"a\": {\n    \"s\": \"x\\\"y,{[:\"\n  },\n  \"e\": [],\n  \"o\": {},\n  \"n\": [\n    1e3,\n    -0,\n    null\n  ]\n}"
        );
        // Only white space changed.
        let squash = |s: &str| s.split_whitespace().collect::<String>();
        assert_eq!(squash(&out), squash(src));
        assert_eq!(pretty_json(b"{\"a\":"), None);
        assert_eq!(pretty_json(b"\"just a string\""), None);
    }
}
