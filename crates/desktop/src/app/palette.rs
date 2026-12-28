//! The Command Palette (Ctrl+P unless changed, or 🔍 beside **Aa**): type a few
//! letters to find a view, an action on the selected flow or held message,
//! a Replay session, a job or a project, and Enter to run it. The search
//! is `crate::palette`; every command does what a button, tab or menu item
//! elsewhere does, and only those that can run now are listed.
//!
//! The commands are listed when the palette opens and kept until it
//! closes, so traffic arriving meanwhile never moves another command under
//! the selection. They name what they act on (a flow, a held message, on
//! or off), so they do what their title says even when things changed.

use std::path::PathBuf;

use egui::text::{LayoutJob, TextFormat};
use egui::{Align2, Key, Modifiers, Sense, Vec2};

use super::{App, ProxyPane, View, organizer::SaveTarget};
use crate::editor::MessageAction;
use crate::history_filter::Target;
use crate::modules::arrange;
use crate::nav::Nav;
use crate::palette::{self, Entry, Hit};

const ROW_H: f32 = 28.0;
const ROWS: usize = 12;
/// How many jobs and Replay sessions are listed, newest first.
const MAX_LISTED: usize = 200;

#[derive(Debug, Clone, PartialEq)]
enum Cmd {
    View(View),
    ExtView(String),
    Pane(ProxyPane),
    Back,
    Forward,
    /// A flow by number, in History.
    OpenFlow(i64),
    Flow(FlowCmd, i64),
    /// History with this filter.
    Search(String),
    /// Search the whole project.
    SearchProject(String),
    HistoryFilter,
    SiteMapFilter,
    ClearFilter,
    HideOutOfScope(bool),
    LineNumbers(bool),
    Intercept(bool),
    ForwardHeld(u64),
    /// Forward the held request on view and hold its response.
    ForwardHoldResponse,
    DropHeld(u64),
    /// Forward (or, when set, drop) the messages held when it was listed.
    ReleaseHeld(Vec<u64>, bool),
    PasteReplay,
    ReopenReplay,
    StartProxy,
    StopProxy,
    PauseRecording(bool),
    OpenBrowser,
    SendReplay,
    Session(i64),
    NewAttack,
    Job(i64),
    Engagement,
    SuppressRules,
    NewNote,
    Lock,
    StopAgents,
    Appearance,
    Shortcuts,
    CustomiseMenu,
    /// Run a workflow, by name, on what is selected.
    Workflow(String),
    RunWorkflowNow,
    Theme(crate::theme::Theme),
    /// One of the person's own themes, by id.
    MyTheme(String),
    Log,
    Project(PathBuf),
    Remote(String, Option<String>),
}

/// What the History row menu offers for one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowCmd {
    Message(MessageAction),
    Stepper,
    Access,
    Smuggle,
    Dom,
    Upload,
    Mine,
    Auth,
    Api,
    Graphql,
    Js,
    Unpack,
    Sequencer,
    Oast,
    Trace,
    References,
}

/// The flow commands: id, title with `#` for the flow number, other names,
/// and the module action it needs (empty: none).
const FLOW_CMDS: &[(&str, &str, &str, &str, FlowCmd)] = &[
    (
        "replay",
        "Send flow # to Replay",
        "repeater resend",
        "",
        FlowCmd::Message(MessageAction::Replay),
    ),
    (
        "intruder",
        "Send flow # to Intruder",
        "fuzzer fuzz attack",
        "",
        FlowCmd::Message(MessageAction::Fuzzer),
    ),
    (
        "stepper",
        "Send flow # to Stepper",
        "chain sequence token macro",
        "stepper.send_to",
        FlowCmd::Stepper,
    ),
    (
        "active",
        "Active scan flow #…",
        "scanner vulnerabilities",
        "active.scan_flows",
        FlowCmd::Message(MessageAction::ActiveScan),
    ),
    (
        "comparer",
        "Send flow # to Comparer",
        "diff",
        "compare.send_to",
        FlowCmd::Message(MessageAction::Comparer),
    ),
    (
        "organizer",
        "Save flow # to Organizer…",
        "evidence note",
        "",
        FlowCmd::Message(MessageAction::Organizer),
    ),
    (
        "note",
        "Add flow # to a note…",
        "annotate notebook comment",
        "",
        FlowCmd::Message(MessageAction::Note),
    ),
    (
        "finding",
        "Record a finding from flow #…",
        "report vulnerability issue manual write",
        "",
        FlowCmd::Message(MessageAction::Finding),
    ),
    (
        "browser-request",
        "Open the request of flow # in a browser",
        "replay live page",
        "browser.open",
        FlowCmd::Message(MessageAction::BrowserRequest),
    ),
    (
        "browser-response",
        "Open the response of flow # in a browser",
        "show live page render",
        "browser.open",
        FlowCmd::Message(MessageAction::BrowserResponse),
    ),
    (
        "references",
        "Find links to flow #",
        "references locator search",
        "",
        FlowCmd::References,
    ),
    (
        "copy-url",
        "Copy URL of flow #",
        "clipboard",
        "",
        FlowCmd::Message(MessageAction::CopyUrl),
    ),
    (
        "copy-curl",
        "Copy flow # as curl",
        "clipboard command",
        "",
        FlowCmd::Message(MessageAction::CopyCurl),
    ),
    (
        "access",
        "Access check of flow #…",
        "idor authorization",
        "",
        FlowCmd::Access,
    ),
    (
        "mine",
        "Mine params of flow #…",
        "param miner hidden inputs",
        "mine.flows",
        FlowCmd::Mine,
    ),
    (
        "smuggle",
        "Smuggle scan flow #…",
        "desync",
        "smuggle.scan_flows",
        FlowCmd::Smuggle,
    ),
    (
        "dom",
        "DOM scan flow #…",
        "xss prototype pollution",
        "dom.scan_flow",
        FlowCmd::Dom,
    ),
    (
        "upload",
        "Upload scan flow #…",
        "file upload bypass traversal",
        "upload.scan_flow",
        FlowCmd::Upload,
    ),
    (
        "auth",
        "Send flow # to Auth workbench",
        "oauth jwt saml",
        "auth.send_to",
        FlowCmd::Auth,
    ),
    (
        "api",
        "Show API operation of flow #",
        "openapi",
        "api.show_flow",
        FlowCmd::Api,
    ),
    (
        "graphql",
        "GraphQL scan of flow #…",
        "introspection",
        "api.graphql_scan",
        FlowCmd::Graphql,
    ),
    (
        "js",
        "Show flow # in JS Miner",
        "javascript",
        "jsminer.analyze_flow",
        FlowCmd::Js,
    ),
    (
        "unpack",
        "Unpack the JavaScript of flow #",
        "bundle modules webpack deobfuscate strings",
        "jsminer.analyze_flow",
        FlowCmd::Unpack,
    ),
    (
        "sequencer",
        "Send flow # to Sequencer",
        "token randomness",
        "",
        FlowCmd::Sequencer,
    ),
    (
        "oast",
        "OAST payload for flow #…",
        "collaborator callback",
        "",
        FlowCmd::Oast,
    ),
    (
        "trace",
        "Trace flow # in Logger",
        "timeline",
        "",
        FlowCmd::Trace,
    ),
];

/// The flow commands as actions a key can be bound to: id and title.
pub(crate) fn flow_actions() -> impl Iterator<Item = (String, String)> {
    FLOW_CMDS.iter().map(|(id, title, ..)| {
        let title = title.replace("flow #", "the selected flow");
        (format!("flow.{id}"), title)
    })
}

/// The shortcut action of a command, by its id.
fn action_of(id: &str) -> &str {
    match id {
        "proxy.start" | "proxy.stop" => "proxy.toggle",
        id => id,
    }
}

/// Names from other tools, or older ones, for views.
fn view_words(id: &str) -> &'static str {
    match id {
        "history" => "flows traffic requests",
        "proxy" => "intercept",
        "replay" => "repeater resend",
        "project" => "scope engagement modules extensions",
        "agent" => "approvals policy ai",
        "findings" => "issues vulnerabilities",
        "fuzzer" => "fuzzer race attack",
        "dashboard" => "jobs",
        "marketplace" => "extensions plugins bapp store install update",
        "search" => "find locator grep project global",
        "sitemap" => "target tree",
        "transform" => "tags hackvertor",
        "sessions" => "cookies login macros",
        "access" => "idor authorization",
        "imports" => "openapi swagger har postman",
        "crawler" => "spider",
        "comparer" => "diff",
        "notes" => "notebook write markdown",
        "stepper" => "chain sequence token macro",
        "collaborator" => "oast callbacks",
        "discovery" => "content dirbuster",
        "attack-surface" => "param miner",
        "auth" => "jwt oauth saml",
        "js-miner" => "javascript secrets",
        "browser" => {
            "live dom invader sinks leads devtools chrome page state storage cookies console"
        }
        "api" => "openapi graphql grpc",
        _ => "",
    }
}

#[derive(Default)]
struct List {
    entries: Vec<Entry>,
    cmds: Vec<Cmd>,
}

impl List {
    fn add(&mut self, cmd: Cmd, id: &str, title: impl Into<String>, words: &str) -> &mut Entry {
        self.cmds.push(cmd);
        self.entries.push(Entry {
            id: id.into(),
            title: title.into(),
            words: words.into(),
            ..Default::default()
        });
        self.entries.last_mut().expect("just added")
    }
}

#[derive(Default)]
pub(super) struct PaletteUi {
    open: bool,
    query: String,
    list: List,
    /// How many of `list` are commands; what is typed adds up to two more
    /// (a flow by number, a History search) after them.
    fixed: usize,
    /// What `hits` was made for (`None`: make it again).
    searched: Option<String>,
    hits: Vec<Hit>,
    selected: usize,
    scroll: bool,
    /// What had the keyboard before, to give it back on Esc.
    focus: Option<egui::Id>,
}

enum Closed {
    Run(usize),
    Cancelled,
}

impl PaletteUi {
    pub(super) fn is_open(&self) -> bool {
        self.open
    }

    fn start(&mut self, list: List, focus: Option<egui::Id>) {
        *self = PaletteUi {
            open: true,
            fixed: list.cmds.len(),
            list,
            focus,
            ..Default::default()
        };
    }

    /// Search again when the text changed. `connected`: flows can be read.
    fn search(&mut self, recent: &[String], connected: bool) {
        if self.searched.as_ref() == Some(&self.query) {
            return;
        }
        self.searched = Some(self.query.clone());
        self.selected = 0;
        self.scroll = true;
        self.list.cmds.truncate(self.fixed);
        self.list.entries.truncate(self.fixed);
        self.hits = palette::search(&self.list.entries, &self.query, recent);
        if !connected {
            return;
        }
        let hit = |index| Hit {
            index,
            marks: Vec::new(),
        };
        if let Some(id) = palette::flow_number(&self.query) {
            self.list.add(
                Cmd::OpenFlow(id),
                "",
                format!("Open flow #{id} in History"),
                "",
            );
            self.hits.insert(0, hit(self.fixed));
        }
        if let Some((filter, is_query)) = palette::history_filter(&self.query) {
            let title = if is_query {
                format!("Filter History: {filter}")
            } else {
                format!("Search History for {filter}")
            };
            self.list.add(Cmd::Search(filter), "", title, "").detail =
                "Replaces History's filter".into();
            self.hits.push(hit(self.list.cmds.len() - 1));
            let text = self.query.trim().to_string();
            let title = format!("Search the project for {text}");
            self.list
                .add(Cmd::SearchProject(text), "", title, "")
                .detail = "Every kind of data".into();
            self.hits.push(hit(self.list.cmds.len() - 1));
        }
    }

    /// Draw the palette and read its keys.
    fn show(&mut self, ctx: &egui::Context, recent: &[String], connected: bool) -> Option<Closed> {
        let screen = ctx.content_rect();
        let width = (screen.width() - 80.0).clamp(200.0, 680.0);
        let rows = (((screen.height() - 180.0) / ROW_H) as usize).clamp(3, ROWS);
        let id = egui::Id::unique("command-palette");
        let area = egui::Modal::default_area(id).anchor(Align2::CENTER_TOP, Vec2::new(0.0, 70.0));
        let mut run = None;
        let modal = egui::Modal::new(id).area(area).show(ctx, |ui| {
            ui.set_width(width);
            // Before the text field, which would take them.
            let (nav, enter) = ui.input_mut(|i| {
                let nav = [
                    (Key::ArrowUp, Nav::Up),
                    (Key::ArrowDown, Nav::Down),
                    (Key::PageUp, Nav::PageUp),
                    (Key::PageDown, Nav::PageDown),
                ]
                .into_iter()
                .find(|(k, _)| i.consume_key(Modifiers::NONE, *k))
                .map(|(_, n)| n);
                (nav, i.consume_key(Modifiers::NONE, Key::Enter))
            });
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .id(id.with("query"))
                    .desired_width(f32::INFINITY)
                    .margin(Vec2::new(8.0, 6.0))
                    .hint_text("Type a command, a view, a flow number or text to find in History"),
            );
            if !field.has_focus() {
                field.request_focus();
            }
            self.search(recent, connected);
            if let Some(to) = nav.and_then(|n| n.target(Some(self.selected), self.hits.len(), rows))
            {
                self.selected = to;
                self.scroll = true;
            }
            if enter && self.selected < self.hits.len() {
                run = Some(self.selected);
            }
            ui.add_space(4.0);
            if self.hits.is_empty() {
                ui.label(egui::RichText::new("No command matches.").weak());
            }
            ui.spacing_mut().item_spacing.y = 0.0;
            // The pointer selects only when it moves, so a list that
            // changes under it does not.
            let moved = ui.input(|i| i.pointer.delta() != Vec2::ZERO);
            egui::ScrollArea::vertical()
                .max_height(ROW_H * rows as f32)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for i in 0..self.hits.len() {
                        let r = self.row(ui, i);
                        if r.hovered() && moved {
                            self.selected = i;
                        }
                        if i == self.selected && std::mem::take(&mut self.scroll) {
                            r.scroll_to_me(None);
                        }
                        if r.clicked() {
                            run = Some(i);
                        }
                    }
                });
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("↑ ↓ choose · Enter run · Esc close")
                    .weak()
                    .small(),
            );
        });
        if let Some(i) = run {
            return Some(Closed::Run(self.hits[i].index));
        }
        modal.should_close().then_some(Closed::Cancelled)
    }

    fn row(&self, ui: &mut egui::Ui, i: usize) -> egui::Response {
        let hit = &self.hits[i];
        let e = &self.list.entries[hit.index];
        let (rect, r) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), ROW_H), Sense::click());
        let on = i == self.selected;
        r.widget_info(|| egui::WidgetInfo::selected(egui::Role::ListBoxOption, true, on, &e.title));
        if !ui.is_rect_visible(rect) {
            return r;
        }
        let v = ui.visuals();
        let (text, strong, weak) = if on {
            let c = v.selection.stroke.color;
            (c, c, c.gamma_multiply(0.75))
        } else {
            (v.text_color(), v.hyperlink_color, v.weak_text_color())
        };
        if on {
            ui.painter().rect_filled(rect, 4.0, v.selection.bg_fill);
        }
        let font = egui::TextStyle::Body.resolve(ui.style());
        let small = egui::TextStyle::Small.resolve(ui.style());
        let inner = rect.shrink2(Vec2::new(8.0, 0.0));
        let keys = ui
            .painter()
            .layout_no_wrap(e.keys.clone(), small.clone(), weak);
        let keys_w = keys.size().x;
        ui.painter().galley(
            egui::pos2(
                inner.right() - keys_w,
                inner.center().y - keys.size().y / 2.0,
            ),
            keys,
            weak,
        );
        // The title with what matched marked, then the detail, cut where
        // the shortcut starts.
        let plain = TextFormat::simple(font.clone(), text);
        let marked = TextFormat {
            underline: egui::Stroke::new(1.0, strong),
            ..TextFormat::simple(font, strong)
        };
        let mut job = LayoutJob::default();
        let mut at = 0;
        for m in &hit.marks {
            job.append(&e.title[at..m.start], 0.0, plain.clone());
            job.append(&e.title[m.clone()], 0.0, marked.clone());
            at = m.end;
        }
        job.append(&e.title[at..], 0.0, plain);
        if !e.detail.is_empty() {
            job.append(&e.detail, 12.0, TextFormat::simple(small, weak));
        }
        job.wrap = egui::text::TextWrapping::truncate_at_width(inner.width() - keys_w - 12.0);
        let galley = ui.painter().layout_job(job);
        ui.painter().galley(
            egui::pos2(inner.left(), inner.center().y - galley.size().y / 2.0),
            galley,
            text,
        );
        r
    }
}

impl App {
    /// Open the palette, or close it. Not over another dialog, which would
    /// be left waiting behind what the command opens.
    pub(super) fn toggle_palette(&mut self, ctx: &egui::Context) {
        if self.palette.open {
            self.close_palette(ctx);
        } else if ctx.memory(|m| m.top_modal_layer().is_none()) {
            self.open_palette(ctx);
        }
    }

    pub(super) fn open_palette(&mut self, ctx: &egui::Context) {
        let list = self.commands();
        self.palette.start(list, ctx.memory(|m| m.focused()));
    }

    /// Close without running anything: the keyboard goes back to where it
    /// was.
    fn close_palette(&mut self, ctx: &egui::Context) {
        if let Some(id) = std::mem::take(&mut self.palette).focus {
            ctx.memory_mut(|m| m.request_focus(id));
        }
    }

    pub(super) fn palette_window(&mut self, ctx: &egui::Context) {
        if !self.palette.open {
            return;
        }
        let connected = self.backend.is_connected();
        match self
            .palette
            .show(ctx, &self.config.palette_recent, connected)
        {
            None => {}
            Some(Closed::Cancelled) => self.close_palette(ctx),
            Some(Closed::Run(i)) => {
                let mut p = std::mem::take(&mut self.palette);
                if palette::touch(&mut self.config.palette_recent, &p.list.entries[i].id) {
                    self.save_config();
                }
                self.run_command(ctx, p.list.cmds.swap_remove(i));
                // The view was drawn before this; draw what the command did.
                ctx.request_repaint();
            }
        }
    }

    /// Every command that can run now: what is at hand first (the held
    /// message, the open request, the selected flow), then the app's.
    fn commands(&self) -> List {
        let mut l = List::default();
        let connected = self.backend.is_connected();
        if connected {
            self.message_commands(&mut l);
            self.workflow_commands(&mut l);
        }
        self.place_commands(&mut l);
        if connected {
            self.daemon_commands(&mut l);
        }
        self.window_commands(&mut l);
        if connected {
            for s in self.sessions.iter().take(MAX_LISTED) {
                let e = l.add(
                    Cmd::Session(s.id),
                    "",
                    format!("Open Replay session {}", s.name),
                    "repeater",
                );
                if let Some(t) = &s.target {
                    e.detail = format!("{}://{}:{}", t.scheme, super::url_host(&t.host), t.port);
                }
            }
            for j in self.fuzzer.all_jobs().take(MAX_LISTED) {
                l.add(
                    Cmd::Job(j.id),
                    "",
                    format!("Open job #{} {}", j.id, j.kind.replace('_', " ")),
                    "results",
                )
                .detail = format!("{} · {}", j.state, j.target);
            }
        }
        let view = super::view_id(self.view).unwrap_or_default();
        for e in &mut l.entries {
            let id = action_of(&e.id);
            if self.keymap.works_in(id, view) {
                e.keys = self.keymap.label(id);
            }
        }
        l
    }

    /// Run the action `id`, as its shortcut does.
    pub(super) fn run_listed(&mut self, ctx: &egui::Context, id: &str) -> bool {
        let mut l = self.commands();
        let Some(i) = l.entries.iter().position(|e| e.id == id) else {
            return false;
        };
        self.run_command(ctx, l.cmds.swap_remove(i));
        true
    }

    /// The workflows that can run on what is selected in the view shown.
    fn workflow_commands(&self, l: &mut List) {
        if !self.modules.enabled("workflows") {
            return;
        }
        if self.view == View::Workflows && !self.workflows.running {
            l.add(
                Cmd::RunWorkflowNow,
                "workflows.run-now",
                "Run now the workflow shown",
                "start active",
            );
        }
        let Some(target) = self.workflow_target() else {
            return;
        };
        for w in self.workflow_menu.for_target(&target) {
            let e = l.add(
                Cmd::Workflow(w.name.clone()),
                &format!("{}{}", crate::keymap::WORKFLOW, w.name),
                format!("Run workflow {}", w.label),
                &w.name,
            );
            e.detail = if w.acts {
                format!(
                    "on {} · up to {} requests",
                    target.describe(),
                    w.request_budget
                )
            } else {
                format!("on {} · sends nothing", target.describe())
            };
            e.quiet_detail = true;
        }
    }

    fn message_commands(&self, l: &mut List) {
        if let Some(id) = self.menu_held() {
            l.add(
                Cmd::ForwardHeld(id),
                "held.forward",
                format!("Forward held message #{id}"),
                "intercept",
            );
            if self.held_item.as_ref().is_some_and(super::gets_response) {
                l.add(
                    Cmd::ForwardHoldResponse,
                    "queue.forward-hold-response",
                    "Forward the held request on view and hold its response",
                    "intercept this response",
                );
            }
            l.add(
                Cmd::DropHeld(id),
                "held.drop",
                format!("Drop held message #{id}"),
                "intercept",
            )
            .detail = "It never reaches its destination".into();
        }
        let held: Vec<u64> = self.queue.items.iter().map(|i| i.id).collect();
        if held.len() > 1 {
            let n = held.len();
            l.add(
                Cmd::ReleaseHeld(held.clone(), false),
                "queue.forward-all",
                format!("Forward all {n} held messages"),
                "intercept",
            );
            l.add(
                Cmd::ReleaseHeld(held, true),
                "queue.drop-all",
                format!("Drop all {n} held messages"),
                "intercept",
            )
            .detail = "They never reach their destination".into();
        }
        l.add(
            Cmd::PasteReplay,
            "replay.paste",
            "New Replay session from the clipboard",
            "paste url curl import repeater",
        )
        .detail = "A URL, a curl command or a whole request".into();
        if let Some(s) = self.replay_closed.first() {
            l.add(
                Cmd::ReopenReplay,
                "replay.reopen",
                format!("Open closed Replay session {} again", s.name),
                "reopen undo delete repeater tab",
            );
        }
        if self.view == View::Replay && self.replay.is_some() && !self.replay_sending {
            l.add(
                Cmd::SendReplay,
                "replay.send",
                "Send the Replay request",
                "repeater",
            );
        }
        let Some(id) = self.selected_flow else { return };
        let about = self
            .history
            .rows
            .iter()
            .find(|f| f.id == id)
            .map(|f| format!("{} {}{}", f.method, f.host, f.path))
            .unwrap_or_default();
        for (cmd_id, title, words, action, cmd) in FLOW_CMDS {
            // The URL is read from the loaded flow.
            let loaded = self.detail.as_ref().is_some_and(|f| f.id == id);
            if (!action.is_empty() && !self.modules.has_action(action))
                || (matches!(
                    cmd,
                    FlowCmd::Message(MessageAction::CopyUrl) | FlowCmd::References
                ) && !loaded)
            {
                continue;
            }
            let e = l.add(
                Cmd::Flow(*cmd, id),
                &format!("flow.{cmd_id}"),
                title.replace('#', &format!("#{id}")),
                words,
            );
            e.detail = about.clone();
            e.quiet_detail = true;
        }
    }

    fn place_commands(&self, l: &mut List) {
        for tab in arrange(self.modules.tabs(), &self.menu.side.order) {
            let cmd = match View::parse(&tab.id) {
                _ if tab.id.starts_with("ext:") => Cmd::ExtView(tab.id.clone()),
                Some(v) => Cmd::View(v),
                None => continue,
            };
            let e = l.add(
                cmd,
                &format!("view.{}", tab.id),
                format!("Go to {}", tab.title),
                view_words(&tab.id),
            );
            e.detail = tab.hint.clone();
        }
        if self.modules.shows("proxy") {
            for (id, pane, words) in [
                ("intercept", ProxyPane::Intercept, "queue held"),
                ("http-rules", ProxyPane::HttpRules, "rewrite rules"),
                ("ws-rules", ProxyPane::WsRules, "rewrite rules"),
                (
                    "settings",
                    ProxyPane::Settings,
                    "listeners ca certificate network logging upstream preferences options",
                ),
            ] {
                l.add(
                    Cmd::Pane(pane),
                    &format!("proxy.{id}"),
                    format!("Go to Proxy › {}", pane.title()),
                    words,
                );
            }
        }
        for (list, id, cmd, title) in [
            (self.places.back_list().next(), "back", Cmd::Back, "Back"),
            (
                self.places.forward_list().next(),
                "forward",
                Cmd::Forward,
                "Forward",
            ),
        ] {
            if let Some(p) = list {
                l.add(
                    cmd,
                    &format!("nav.{id}"),
                    format!("{title} to {}", self.place_title(p)),
                    "previous next view",
                );
            }
        }
    }

    fn daemon_commands(&self, l: &mut List) {
        let on = self.queue.settings.enabled;
        l.add(
            Cmd::Intercept(!on),
            "intercept",
            if on {
                "Turn intercept off"
            } else {
                "Turn intercept on"
            },
            "toggle hold",
        );
        match &self.proxy {
            Some(p) if p.running => {
                l.add(Cmd::StopProxy, "proxy.stop", "Stop proxy", "listener")
                    .detail = format!("Every listener: {}", super::listening(p));
            }
            Some(_) => {
                l.add(Cmd::StartProxy, "proxy.start", "Start proxy", "listener");
            }
            None => {}
        }
        if self.proxy_settings.logging_with_paused(true).is_some() {
            let paused = self.proxy_settings.recording_paused();
            l.add(
                Cmd::PauseRecording(!paused),
                "recording",
                if paused {
                    "Resume recording"
                } else {
                    "Pause recording"
                },
                "history logging",
            )
            .detail = "Whether proxied traffic is stored in History".into();
        }
        if self.modules.has_action("browser.open") {
            l.add(
                Cmd::OpenBrowser,
                "browser.open",
                "Open browser",
                "managed chrome chromium edge",
            )
            .detail = "A throwaway profile that uses this project's proxy".into();
        }
        l.add(
            Cmd::NewAttack,
            "intruder.new",
            "New Intruder attack",
            "fuzzer tab",
        );
        l.add(
            Cmd::Engagement,
            "engagement.new",
            "New engagement…",
            "scope target",
        );
        l.add(Cmd::NewNote, "notes.new", "New note", "notebook write");
        l.add(
            Cmd::SuppressRules,
            "findings.suppress",
            "Suppression rules…",
            "findings false positives",
        );
        if self.lock.state.is_some() {
            use super::lock::Shown;
            let title = match self.lock.shown() {
                Shown::Off => "Set a passphrase lock…",
                Shown::Locked => "Unlock with your passphrase…",
                Shown::Unlocked => "Lock now",
            };
            l.add(Cmd::Lock, "lock", title, "passphrase lock unlock");
        }
        if self.agent.state.policy.as_ref().is_some_and(|p| !p.stopped) {
            let e = l.add(
                Cmd::StopAgents,
                "agents.stop",
                "Stop all agents",
                "kill switch",
            );
            e.detail = "Refuses every agent call and cancels their jobs".into();
        }
    }

    fn window_commands(&self, l: &mut List) {
        l.add(
            Cmd::HistoryFilter,
            "history.filter",
            "History filter settings…",
            "mime status methods",
        );
        l.add(
            Cmd::SiteMapFilter,
            "sitemap.filter",
            "Site map filter settings…",
            "mime status methods",
        );
        if !self.filter_input.trim().is_empty() {
            l.add(
                Cmd::ClearFilter,
                "history.clear-filter",
                "Clear History's filter",
                "reset",
            )
            .detail = self.filter_input.trim().into();
        }
        let hidden = self.config.hide_out_of_scope;
        l.add(
            Cmd::HideOutOfScope(!hidden),
            "history.scope",
            if hidden {
                "Show out-of-scope flows in History"
            } else {
                "Hide out-of-scope flows in History"
            },
            "toggle",
        );
        let numbers = self.config.line_numbers;
        l.add(
            Cmd::LineNumbers(!numbers),
            "editor.lines",
            if numbers {
                "Hide line numbers"
            } else {
                "Show line numbers"
            },
            "request response panes toggle",
        );
        l.add(
            Cmd::Appearance,
            "appearance",
            "Appearance…",
            "theme font colours colors zoom preferences layout",
        );
        l.add(
            Cmd::Shortcuts,
            "shortcuts",
            "Keyboard shortcuts…",
            "keys keybindings hotkeys preferences",
        );
        l.add(
            Cmd::CustomiseMenu,
            "menu.customise",
            "Customise menu…",
            "customize sidebar top bar toolbar buttons views tabs size icons most used preferences",
        );
        l.add(
            Cmd::Log,
            "log",
            if self.show_log {
                "Hide log"
            } else {
                "Show log"
            },
            "errors messages",
        );
        for p in &self.config.recent_projects {
            let current = self.project.as_ref().and_then(|e| e.local_project());
            if current != Some(p.as_path()) {
                l.add(
                    Cmd::Project(p.clone()),
                    "",
                    format!("Open project {}", p.display()),
                    "recent switch",
                );
            }
        }
        for r in &self.config.recent_remotes {
            if self.project.as_ref().is_none_or(|e| e.label() != r.url) {
                l.add(
                    Cmd::Remote(r.url.clone(), r.remote_bin.clone()),
                    "",
                    format!("Open remote project {}", r.url),
                    "recent switch ssh",
                );
            }
        }
        // Apply in the Appearance window would undo a theme set beside it.
        if !self.appearance.open {
            let look = &self.appearance.applied;
            for t in look.customs() {
                if look.custom() != Some(t) {
                    l.add(
                        Cmd::MyTheme(t.id.clone()),
                        "",
                        format!("Theme: {}", t.name),
                        "appearance colours colors my own custom",
                    );
                }
            }
            for (theme, label) in crate::theme::ALL {
                if look.custom().is_some() || *theme != look.theme {
                    l.add(
                        Cmd::Theme(*theme),
                        "",
                        format!("Theme: {label}"),
                        "appearance colours colors",
                    );
                }
            }
        }
    }

    fn run_command(&mut self, ctx: &egui::Context, cmd: Cmd) {
        match cmd {
            Cmd::View(v) => self.view = v,
            Cmd::ExtView(id) => self.show_extension_view(id),
            Cmd::Pane(p) => {
                self.view = View::Proxy;
                self.proxy_pane = p;
            }
            Cmd::Back => self.nav_back(1),
            Cmd::Forward => self.nav_forward(1),
            Cmd::OpenFlow(id) => self.open_in_history(id),
            Cmd::Flow(c, id) => self.run_flow_command(c, id),
            Cmd::SearchProject(text) => self.search_for(text),
            Cmd::Search(q) => {
                self.view = View::History;
                self.filter_input = q;
                self.apply_filter();
            }
            Cmd::HistoryFilter => {
                self.view = View::History;
                self.open_filter(Target::History);
            }
            Cmd::SiteMapFilter => {
                self.view = View::SiteMap;
                self.open_filter(Target::SiteMap);
            }
            Cmd::ClearFilter => {
                self.filter_input.clear();
                self.apply_filter();
            }
            Cmd::HideOutOfScope(hide) => {
                self.config.hide_out_of_scope = hide;
                self.save_config();
                self.apply_filter();
            }
            Cmd::LineNumbers(on) => crate::editor::set_line_numbers(ctx, on),
            Cmd::Intercept(on) => self.set_intercept(on),
            Cmd::ForwardHeld(id) => self.forward_held(id),
            Cmd::ForwardHoldResponse => self.forward_and_hold_response(),
            Cmd::DropHeld(id) => self.backend.drop_held(id),
            Cmd::ReleaseHeld(ids, drop) => self.release_held(ids, drop),
            Cmd::PasteReplay => self.replay_paste(),
            Cmd::ReopenReplay => self.replay_reopen_last(),
            Cmd::StartProxy => self
                .backend
                .start_proxy_as_saved(self.listen_input.trim().to_string()),
            Cmd::StopProxy => self.backend.stop_proxy(),
            Cmd::PauseRecording(paused) => {
                if let Some(s) = self.proxy_settings.logging_with_paused(paused) {
                    self.backend.set_proxy_logging(s);
                }
            }
            Cmd::OpenBrowser => self.open_managed_browser(),
            Cmd::SendReplay => self.send_replay(),
            Cmd::Session(id) => {
                self.view = View::Replay;
                self.select_session(id);
            }
            Cmd::NewAttack => {
                self.view = View::Fuzzer;
                self.fuzzer.add_attack();
            }
            Cmd::Job(id) => self.open_job(id),
            Cmd::Engagement => self.open_engagement_dialog(None),
            Cmd::SuppressRules => self.open_rule_editor(),
            Cmd::NewNote => self.new_note(),
            Cmd::StopAgents => self.stop_agents(),
            Cmd::Lock => self.lock_toggle(),
            Cmd::Appearance => self.open_appearance(),
            Cmd::Shortcuts => self.open_shortcuts(),
            Cmd::CustomiseMenu => self.open_customise(),
            Cmd::Workflow(name) => self.run_workflow(&name),
            Cmd::RunWorkflowNow => self.workflows_run_now(),
            Cmd::Theme(t) => {
                self.appearance.applied.use_theme(t);
                self.keep_look(ctx);
            }
            Cmd::MyTheme(id) => {
                if self.appearance.applied.use_custom(&id) {
                    self.keep_look(ctx);
                }
            }
            Cmd::Log => self.show_log = !self.show_log,
            Cmd::Project(p) => self.open_project(p),
            Cmd::Remote(url, bin) => self.open_remote(&url, bin.as_deref()),
        }
    }

    fn keep_look(&mut self, ctx: &egui::Context) {
        self.apply_look(ctx);
        self.appearance.applied.store(&mut self.config);
        self.save_config();
    }

    fn run_flow_command(&mut self, cmd: FlowCmd, id: i64) {
        match cmd {
            FlowCmd::Message(MessageAction::CopyUrl) => {
                if let Some(f) = self.detail.clone().filter(|f| f.id == id) {
                    self.flow_message_action(&f, MessageAction::CopyUrl);
                }
            }
            FlowCmd::Message(MessageAction::Replay) => self.backend.create_replay(id),
            FlowCmd::Message(MessageAction::Fuzzer) => self.fuzz_flow(id),
            FlowCmd::Message(MessageAction::ActiveScan) => self.open_active_flow(id),
            FlowCmd::Message(MessageAction::Comparer) => self.compare_from_flow(id),
            FlowCmd::Message(MessageAction::Organizer) => {
                self.organizer_save_form(SaveTarget::Flow(id))
            }
            FlowCmd::Message(MessageAction::Note) => {
                self.add_to_note(vec![crate::notebook::Ref::flow(id)], None);
            }
            FlowCmd::Message(MessageAction::Finding) => self.record_finding_form(id, None),
            FlowCmd::Message(
                a @ (MessageAction::BrowserRequest | MessageAction::BrowserResponse),
            ) => self.open_flow_message(id, a),
            FlowCmd::Message(MessageAction::CopyCurl) => self.backend.flow_copy(
                vec![id],
                crate::client::CopyAs::Curl,
                self.hist.copy_credentials,
            ),
            FlowCmd::Stepper => self.stepper_from_flows(&[id]),
            FlowCmd::Access => self.open_access_flow(id),
            FlowCmd::Smuggle => self.open_smuggle_flow(id),
            FlowCmd::Dom => self.open_dom_flow(id),
            FlowCmd::Upload => self.open_upload_flow(id),
            FlowCmd::Mine => self.open_mine_flow(id),
            FlowCmd::Auth => self.open_auth_flow(id),
            FlowCmd::Api => self.open_api_flow(id),
            FlowCmd::Graphql => self.open_graphql_scan_flow(id),
            FlowCmd::Js => self.open_js_flow(id),
            FlowCmd::Unpack => self.unpack_flow(id),
            FlowCmd::Sequencer => self.sequencer_from_flow(id),
            FlowCmd::Oast => self.collab_from_flow(id),
            FlowCmd::Trace => self.logger_trace_flow(id),
            FlowCmd::References => {
                let f = self.detail.as_ref().filter(|f| f.id == id);
                if let Some(url) = f.and_then(super::auth::request_url) {
                    self.search_references(&url);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::view_id;

    fn list() -> List {
        let mut l = List::default();
        l.add(
            Cmd::View(View::History),
            "view.history",
            "Go to History",
            "",
        );
        l.add(Cmd::View(View::Replay), "view.replay", "Go to Replay", "");
        l.add(Cmd::Appearance, "appearance", "Appearance…", "theme");
        l
    }

    /// One frame with these events; what the palette said.
    fn frame(ctx: &egui::Context, p: &mut PaletteUi, events: Vec<egui::Event>) -> Option<Cmd> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(900.0, 600.0),
            )),
            events,
            ..Default::default()
        };
        let mut out = None;
        let mut cancelled = false;
        let mut full = ctx.run_ui(input, |ui| match p.show(ui.ctx(), &[], true) {
            Some(Closed::Run(i)) => out = Some(p.list.cmds[i].clone()),
            Some(Closed::Cancelled) => cancelled = true,
            None => {}
        });
        full.textures_delta.clear();
        if cancelled {
            p.open = false;
        }
        out
    }

    fn key(key: Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }
    }

    fn opened(ctx: &egui::Context) -> PaletteUi {
        let mut p = PaletteUi::default();
        p.start(list(), None);
        // The field takes the keyboard in the first frame.
        assert_eq!(frame(ctx, &mut p, vec![]), None);
        p
    }

    #[test]
    fn typing_and_enter_run_the_best_match() {
        let ctx = egui::Context::default();
        let mut p = opened(&ctx);
        let typed = vec![egui::Event::Text("theme".into())];
        assert_eq!(frame(&ctx, &mut p, typed), None);
        assert_eq!(p.query, "theme");
        assert_eq!(
            frame(&ctx, &mut p, vec![key(Key::Enter)]),
            Some(Cmd::Appearance)
        );
    }

    #[test]
    fn enter_in_the_frame_of_the_last_letter_runs_what_was_typed() {
        let ctx = egui::Context::default();
        let mut p = opened(&ctx);
        let events = vec![egui::Event::Text("theme".into()), key(Key::Enter)];
        assert_eq!(frame(&ctx, &mut p, events), Some(Cmd::Appearance));
    }

    #[test]
    fn arrows_choose_and_escape_closes() {
        let ctx = egui::Context::default();
        let mut p = opened(&ctx);
        frame(&ctx, &mut p, vec![key(Key::ArrowDown)]);
        assert_eq!(p.selected, 1);
        assert_eq!(
            frame(&ctx, &mut p, vec![key(Key::Enter)]),
            Some(Cmd::View(View::Replay))
        );
        assert_eq!(frame(&ctx, &mut p, vec![key(Key::Escape)]), None);
        assert!(!p.is_open());
    }

    #[test]
    fn a_number_opens_the_flow_and_text_searches() {
        let mut p = PaletteUi::default();
        p.start(list(), None);
        let cmds = |p: &PaletteUi| -> Vec<Cmd> {
            p.hits
                .iter()
                .map(|h| p.list.cmds[h.index].clone())
                .collect()
        };
        p.query = "42".into();
        p.search(&[], true);
        assert_eq!(
            cmds(&p),
            [
                Cmd::OpenFlow(42),
                Cmd::Search("\"42\"".into()),
                Cmd::SearchProject("42".into())
            ]
        );
        // The ones made for "42" are gone, the commands are still there.
        p.query = "replay".into();
        p.search(&[], true);
        assert_eq!(
            cmds(&p),
            [
                Cmd::View(View::Replay),
                Cmd::Search("\"replay\"".into()),
                Cmd::SearchProject("replay".into())
            ]
        );
        p.query = "42 ".into();
        p.search(&[], false);
        assert!(cmds(&p).is_empty());
    }

    #[test]
    fn views_keep_their_ids_and_hints_name_no_keys() {
        for (id, _, hint) in crate::modules::KNOWN_VIEWS {
            assert!(!hint.contains("Ctrl+"), "{id}: keys can be changed");
            // The id the recent list keeps is the view's.
            assert_eq!(view_id(View::parse(id).unwrap()), Some(*id));
        }
    }

    /// Commands and shortcuts meet by id, so a command with an id must be
    /// an action, or its key would never show and never run it.
    #[test]
    fn every_command_with_an_id_is_an_action() {
        let keys = crate::keymap::Keymap::default();
        let source = include_str!("palette.rs");
        let mut seen = 0;
        for id in [
            "held.forward",
            "held.drop",
            "queue.forward-hold-response",
            "queue.forward-all",
            "queue.drop-all",
            "replay.paste",
            "replay.reopen",
            "replay.send",
            "nav.back",
            "nav.forward",
            "intercept",
            "proxy.start",
            "proxy.stop",
            "recording",
            "browser.open",
            "intruder.new",
            "engagement.new",
            "notes.new",
            "findings.suppress",
            "agents.stop",
            "lock",
            "history.filter",
            "sitemap.filter",
            "history.clear-filter",
            "history.scope",
            "appearance",
            "shortcuts",
            "editor.lines",
            "menu.customise",
            "log",
            "workflows.run-now",
        ] {
            assert!(keys.knows(action_of(id)), "{id}");
            seen += usize::from(source.matches(&format!("\"{id}\",")).count() > 1);
        }
        // nav.* are put together from two parts.
        assert_eq!(seen, 29);
        for (id, title) in flow_actions() {
            assert!(keys.knows(&id));
            assert!(!title.contains('#'), "{title}");
        }
    }

    #[test]
    fn flow_commands_have_ids_of_their_own_and_name_the_flow() {
        let mut ids: Vec<&str> = FLOW_CMDS.iter().map(|c| c.0).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), FLOW_CMDS.len());
        assert!(FLOW_CMDS.iter().all(|c| c.1.contains('#')));
    }
}
