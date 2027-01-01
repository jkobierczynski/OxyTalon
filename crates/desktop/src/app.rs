//! The window: project and daemon, history with flow detail, intercept and
//! replay. Every action is a call on [`Backend`]; this file only lays out
//! state and turns clicks and keys into calls.

use std::path::PathBuf;

use egui::{Align2, Color32, Key, Rect, RichText, Sense, Vec2};
use oxytalon_api::pb;

use crate::client::{ApiError, Backend, ConnState, Endpoint, FlowPurpose, Msg, Reply};
use crate::config::{self, Config};
use crate::diff::{self, DiffRow, Kind};
use crate::editor::{ByteEditor, MessageAction};
use crate::filter_recent::Act;
use crate::notebook::Ref;
use crate::state::{
    self, History, InterceptQueue, Log, VIEW_BYTES, decoded_message, decoding_label, held_bytes,
};

mod access;
mod accounts;
mod active;
mod agent;
mod api;
mod api_authz;
mod api_graphql;
mod api_grpc;
mod appearance;
mod auth;
mod browser;
mod collaborator;
mod compare;
mod console;
mod crawl;
mod crawl_browser;
mod dash_sends;
mod dashboard;
pub mod decoder;
mod discover;
mod dom;
mod ext_cells;
mod ext_settings;
pub mod ext_views;
mod extensions;
mod extract;
mod findings;
mod flow_view;
pub mod fuzzer;
mod grpc_view;
pub(crate) mod hidden;
mod highlighter;
mod history;
mod history_filter;
mod imports;
mod js_unpack;
mod jsminer;
mod lock;
mod log_table;
mod logger;
mod manual_finding;
mod marketplace;
mod menu;
mod mine;
mod msg_panes;
mod network;
mod note_pictures;
mod notes;
mod open_in_browser;
mod organizer;
mod page_state;
mod palette;
mod panes_settings;
mod pauses;
mod pipes;
mod playbooks;
mod pools;
mod proxy_settings;
mod quick;
mod reflections;
mod render_view;
mod replay_closed;
mod replay_options;
mod replay_sends;
mod rule_dialog;
mod saved_filters;
mod scope;
mod search;
mod secrets;
mod sent_by;
mod sequencer;
mod session_auth;
mod session_check;
mod sessions;
mod shortcuts;
mod sitemap;
mod smuggler;
mod stepper;
mod team;
mod together;
mod toolbar;
mod transform;
mod upload;
pub mod verification;
mod vuln;
mod websockets;
mod workflow_canvas;
pub mod workflow_menu;
mod workflow_run_panel;
mod workflow_triggers;
pub mod workflows;

pub(crate) use palette::flow_actions;

const ROW_H_PT: f32 = 20.0;

/// The row height at the zoom of the pane being drawn.
pub(crate) fn row_h() -> f32 {
    crate::panes::z(ROW_H_PT)
}
pub(crate) const RED: Color32 = Color32::from_rgb(235, 90, 80);
const GREEN: Color32 = Color32::from_rgb(90, 190, 110);
const AMBER: Color32 = Color32::from_rgb(230, 170, 60);
const BLUE: Color32 = Color32::from_rgb(110, 160, 230);
/// The colours above; `crate::text_color` darkens text in them on light themes.
pub(crate) const STATUS_COLORS: [Color32; 4] = [RED, GREEN, AMBER, BLUE];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    History,
    Proxy,
    Replay,
    Project,
    Agent,
    Findings,
    /// Search over everything in the project.
    Search,
    Fuzzer,
    /// The jobs Dashboard: running jobs across every tool, with summary cards.
    Dashboard,
    SiteMap,
    Decoder,
    Sessions,
    WebSockets,
    Imports,
    Crawler,
    Sequencer,
    Comparer,
    Collaborator,
    Discovery,
    Logger,
    Organizer,
    Workflows,
    /// Playbooks: start a chain of jobs and follow its runs.
    Playbooks,
    /// Console: streaming shell commands on the daemon's host.
    Console,
    /// Stepper: requests that use values from the answers before them.
    Stepper,
    Notes,
    /// Access control: identity, IDOR and vertical checks, and their results.
    Access,
    /// The attack-surface inventory: hidden inputs Param Miner found, and
    /// the auto-mine queue.
    AttackSurface,
    /// Highlight rules and the values they extracted.
    Highlighter,
    /// The Auth workbench: JWT, OAuth2/OIDC, PKCE, SAML and redirect-URI.
    Auth,
    /// JS Miner: what the daemon found in captured JavaScript.
    JsMiner,
    /// Request smuggling: start scans and read the detection techniques.
    Smuggler,
    /// DOM security: start DOM XSS and open-redirect scans.
    Dom,
    /// The linked managed browser: what pages did with outside text.
    Browser,
    /// Upload scanner: start file-upload scans and read the techniques.
    Upload,
    /// Transform tags: write tagged input and preview what it expands to.
    Transform,
    /// The API workbench: coverage of stored API models, undocumented
    /// routes, schemas.
    Api,
    /// Components and CVEs: software found in traffic and the published
    /// vulnerabilities of its versions.
    Components,
    /// The extension marketplace: search, review, install, update.
    Marketplace,
    /// An extension's tool view (which one: `ExtViews::current`).
    Extension,
}

impl View {
    pub fn parse(s: &str) -> Option<View> {
        Some(match s {
            "history" => View::History,
            "proxy" | "intercept" => View::Proxy,
            "replay" => View::Replay,
            "project" => View::Project,
            "agent" => View::Agent,
            "findings" => View::Findings,
            "search" | "find" => View::Search,
            "fuzzer" | "intruder" => View::Fuzzer,
            "dashboard" | "jobs" => View::Dashboard,
            "sitemap" | "site-map" => View::SiteMap,
            "decoder" => View::Decoder,
            "sessions" => View::Sessions,
            "websockets" | "ws" => View::WebSockets,
            "imports" | "import" => View::Imports,
            "crawler" | "crawl" => View::Crawler,
            "sequencer" | "seq" => View::Sequencer,
            "comparer" | "compare" => View::Comparer,
            "collaborator" | "oast" => View::Collaborator,
            "discovery" | "discover" => View::Discovery,
            "logger" | "log" => View::Logger,
            "organizer" | "org" => View::Organizer,
            "workflows" | "workflow" => View::Workflows,
            "playbooks" | "playbook" => View::Playbooks,
            "console" => View::Console,
            "stepper" => View::Stepper,
            "notes" => View::Notes,
            "access" | "access-control" => View::Access,
            "attack-surface" | "attack_surface" => View::AttackSurface,
            "highlighter" | "highlight" => View::Highlighter,
            "auth" => View::Auth,
            "js-miner" | "jsminer" | "js" => View::JsMiner,
            "smuggler" | "smuggle" => View::Smuggler,
            "dom" => View::Dom,
            "browser" => View::Browser,
            "upload" => View::Upload,
            "transform" | "tags" => View::Transform,
            "api" | "apis" => View::Api,
            "components" | "component" | "vuln" => View::Components,
            "marketplace" | "market" => View::Marketplace,
            _ => return None,
        })
    }
}

/// The registry id of a view (the inverse of [`View::parse`]).
pub fn view_id(v: View) -> Option<&'static str> {
    crate::modules::KNOWN_VIEWS
        .iter()
        .map(|(id, _, _)| *id)
        .find(|id| View::parse(id) == Some(v))
}

/// The Proxy view's inner panes, in Burp's layout: the intercept queue,
/// then the two match-and-replace rule tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyPane {
    Intercept,
    HttpRules,
    WsRules,
    /// The proxy's settings (interception rules first).
    Settings,
}

impl ProxyPane {
    fn title(self) -> &'static str {
        match self {
            ProxyPane::Intercept => "Intercept",
            ProxyPane::HttpRules => "HTTP match and replace",
            ProxyPane::WsRules => "WebSocket match and replace",
            ProxyPane::Settings => "Settings",
        }
    }
}

/// A place the Back and Forward buttons go to: a view, with the Proxy
/// view's pane or the extension view it showed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    view: View,
    pane: Option<ProxyPane>,
    ext: Option<String>,
}

/// The rows a click on `id` marks: a plain click marks only it,
/// Ctrl (Cmd) toggles it, Shift adds the range from `anchor` in list order.
fn mark_rows<T: Copy + Ord>(
    marked: &mut std::collections::BTreeSet<T>,
    order: &[T],
    anchor: Option<T>,
    id: T,
    toggle: bool,
    range: bool,
) {
    let pos = |x: T| order.iter().position(|&o| o == x);
    if range && let (Some(a), Some(b)) = (anchor.and_then(pos), pos(id)) {
        let (lo, hi) = (a.min(b), a.max(b));
        marked.extend(&order[lo..=hi]);
    } else if toggle {
        if !marked.remove(&id) {
            marked.insert(id);
        }
    } else {
        marked.clear();
        marked.insert(id);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayTab {
    Response,
    Diff,
}

/// Matches flows scope did not refuse.
const IN_SCOPE_ONLY: &str = r#"NOT error~"out of scope""#;
/// Matches flows with a highlight or a comment.
const MARKED_ONLY: &str = "(highlight:* OR comment:*)";

/// `filter`, narrowed to flows with a highlight or comment when `marked`
/// is set and to flows scope did not refuse when `hide` is set.
fn history_query(filter: &str, hide: bool, marked: bool) -> String {
    let filter = filter.trim();
    let mut parts = Vec::new();
    if marked {
        parts.push(MARKED_ONLY);
    }
    if hide {
        parts.push(IN_SCOPE_ONLY);
    }
    if parts.is_empty() {
        return filter.to_string();
    }
    let filter = format!("({filter})");
    if filter != "()" {
        parts.insert(0, &filter);
    }
    parts.join(" AND ")
}

/// The path and query of a request target: origin form as is, the part
/// after the authority for absolute form (forward proxy requests).
fn path_and_query(target: &str) -> Option<&str> {
    if target.starts_with('/') {
        return Some(target);
    }
    let rest = &target[target.find("://")? + 3..];
    rest.find('/').map(|i| &rest[i..])
}

/// Ranges in one "Show in History" filter (the query language takes 1000 per list).
const FILTER_RANGES: usize = 1000;

/// A History filter that matches these flows, as one list of ids and ranges
/// (`id=4161-4164,4170`). Past [`FILTER_RANGES`] ranges the rest is left out.
fn ids_filter(ids: &[i64]) -> String {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let mut ranges: Vec<(i64, i64)> = Vec::new();
    for id in ids {
        match ranges.last_mut() {
            Some(last) if last.1 + 1 == id => last.1 = id,
            _ => ranges.push((id, id)),
        }
    }
    if ranges.is_empty() {
        return String::new();
    }
    let items: Vec<String> = ranges
        .iter()
        .take(FILTER_RANGES)
        .map(|&(lo, hi)| {
            if lo == hi {
                lo.to_string()
            } else {
                format!("{lo}-{hi}")
            }
        })
        .collect();
    format!("id={}", items.join(","))
}

/// One row of a [`egui::ScrollArea::show_rows`] list, exactly `height` tall.
/// `show_rows` places rows by the height it is given, so a row drawn shorter
/// leaves the list ending above the bottom of its pane.
fn fixed_row<R>(ui: &mut egui::Ui, height: f32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.allocate_ui_with_layout(
        Vec2::new(ui.available_width(), height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_height(height);
            ui.set_max_height(height);
            add(ui)
        },
    )
    .inner
}

fn status_color(status: Option<u32>, error: bool, default: Color32) -> Color32 {
    match status.map(|s| s / 100) {
        Some(2) => GREEN,
        Some(3) => BLUE,
        Some(4) => AMBER,
        Some(5) => RED,
        None if error => RED,
        _ => default,
    }
}

/// The project to open on start.
pub enum Open {
    /// A project directory on this machine.
    Local(PathBuf),
    /// A remote project URL and, optionally, the remote binary.
    Remote(String, Option<String>),
}

pub struct App {
    /// Encrypt a project that is made from here as a whole.
    encrypt_new: Option<&'static str>,
    appearance: appearance::AppearanceUi,
    /// The keys in use, and the window that changes them.
    keymap: crate::keymap::Keymap,
    shortcuts: shortcuts::ShortcutsUi,
    /// The Command Palette.
    palette: palette::PaletteUi,
    /// When to colour the native title bar again (Windows); see
    /// `sync_title_bar`.
    title_bar: crate::theme::TitleBarSync,
    /// The window's title as it was set last.
    title: String,
    /// The project whose server keeps the one asked for from opening, and
    /// whether stopping it was clicked once.
    other_server: Option<(PathBuf, bool)>,
    backend: Backend,
    config: Config,
    config_path: Option<PathBuf>,
    /// The daemon this window talks to.
    project: Option<Endpoint>,
    project_input: String,
    /// "Open remote project": an `ssh://` URL and the remote binary.
    remote_input: String,
    remote_bin_input: String,
    conn: ConnState,
    view: View,
    log: Log,
    show_log: bool,
    // Project.
    status: Option<pb::StatusReply>,
    proxy: Option<pb::ProxyStatusReply>,
    listen_input: String,
    ca_path_input: String,
    // Managed browser.
    browser_input: String,
    browser_url_input: String,
    /// The browser discovery finds (`$OXYTALON_BROWSER` or a standard location).
    browser_found: Result<oxytalon_browser::Browser, String>,
    /// Managed browsers launched from this window that are still running.
    browsers: Vec<oxytalon_browser::Launched>,
    // History.
    history: History,
    filter_input: String,
    focus_filter: bool,
    /// History's filter field, with the filters used before.
    filter_field: crate::filter_recent::FilterField,
    saved_filters: saved_filters::SavedFilters,
    hist: history::HistoryUi,
    /// History's filter settings window, while open.
    filter_dialog: Option<history_filter::FilterDialog>,
    /// The shared flow list was last loaded for the Site map.
    list_for_sitemap: bool,
    selected_flow: Option<i64>,
    detail: Option<pb::Flow>,
    /// The History detail: request and response side by side, each with its
    /// own view mode, original/sent toggle and key.
    /// History's (and the Site map's) request and response.
    flow_view: flow_view::FlowView,
    /// What the detail view currently shows, to reload it when this changes.
    detail_key: Option<(i64, u64)>,
    scroll_to_selected: bool,
    /// A flow opened from another view: page History until its row is
    /// loaded, then scroll to it.
    reveal_flow: Option<i64>,
    /// The reveal follows the list starting over, not a request: say
    /// nothing when the flow is not in it.
    reveal_quiet: bool,
    /// The view menu: the views each bar lists (`app/menu.rs`) and the
    /// window that changes them.
    menu: crate::menu::Menu,
    customise: Option<menu::Customise>,
    /// The two bars: which one holds each group of controls, and their
    /// state while one is dragged (`app/toolbar.rs`).
    toolbars: crate::toolbars::Toolbars,
    tb: toolbar::TbState,
    // Intercept.
    queue: InterceptQueue,
    icpt_filter_input: String,
    focus_icpt_filter: bool,
    icpt_responses: bool,
    icpt_websockets: bool,
    held_selected: Option<u64>,
    held_item: Option<pb::InterceptedItem>,
    held_editor: ByteEditor,
    /// The held message's message panes.
    held_panes: msg_panes::PaneRuns,
    held_pane_tabs: msg_panes::PaneTabs,
    panes_settings: panes_settings::PanesSettings,
    pipes: pipes::Pipes,
    /// Replay's message panes (request and response).
    replay_panes: msg_panes::PaneRuns,
    replay_req_tabs: msg_panes::PaneTabs,
    replay_resp_tabs: msg_panes::PaneTabs,
    /// Bumped when the message panes are saved, so views run them again.
    panes_gen: u64,
    /// The Inspector beside the held message.
    held_inspector: flow_view::EditorInspector,
    /// Edit as JSON for a held gRPC message, and the item it was opened on.
    held_grpc: grpc_view::GrpcEdit,
    held_grpc_for: Option<u64>,
    held_update_cl: bool,
    /// The held message is shown (and edited) with its body decoded.
    held_decoded: bool,
    /// The places visited, for Back and Forward.
    places: crate::places::Places<Place>,
    // Proxy view panes and match-and-replace rules.
    proxy_pane: ProxyPane,
    rules: Vec<pb::MatchReplaceRule>,
    /// Match-and-replace presets, fetched when the HTTP rules pane first shows.
    rule_presets: Option<Vec<pb::MatchReplacePreset>>,
    ws_rules: Vec<pb::WsMatchReplaceRule>,
    rule_selected: Option<i64>,
    ws_rule_selected: Option<i64>,
    /// The Add/Edit rule dialog (HTTP or WebSocket), when open.
    rule_dialog: Option<rule_dialog::RuleDialog>,
    // Replay.
    sessions: Vec<pb::ReplaySession>,
    replay_selected: Option<i64>,
    replay: Option<pb::GetReplaySessionReply>,
    /// The draft: the request being edited, the one Send sends.
    replay_editor: ByteEditor,
    /// The past send looked at instead of the draft.
    replay_sends: replay_sends::Sends,
    /// Deleted sessions that can be opened again, the last one first.
    replay_closed: Vec<pb::ReplaySession>,
    /// The Inspector beside Replay's request and response.
    replay_inspector: flow_view::EditorInspector,
    /// Edit as JSON for a gRPC request, and the session it was opened on.
    replay_grpc: grpc_view::GrpcEdit,
    replay_grpc_for: Option<i64>,
    /// Request versions (Repeater-style tabs) for the selected session,
    /// client-side only.
    replay_versions: crate::versions::Versions,
    /// Marked held messages, and what the message editors asked for.
    quick: quick::Quick,
    /// Sessions marked in the list (Ctrl/Shift+click) for deleting.
    replay_marked: std::collections::BTreeSet<i64>,
    /// Sessions waiting for the delete confirmation.
    replay_confirm_delete: Option<Vec<i64>>,
    /// The project's default request options (sessions without their own).
    replay_defaults: pb::ReplaySettings,
    /// The last send's redirect chain, or why a redirect was not followed.
    replay_note: Option<String>,
    replay_timeout_s: u32,
    replay_sending: bool,
    replay_tab: ReplayTab,
    response_view: ByteEditor,
    response_title: String,
    response_shown: Option<i64>,
    /// Where the request's values come back in it.
    reflections: reflections::Shown,
    diff_a: String,
    diff_b: String,
    diff_request: bool,
    /// Compare bodies as captured instead of decoded.
    diff_raw: bool,
    diff_rows: Vec<DiffRow>,
    diff_title: String,
    // Agent.
    agent: agent::AgentUi,
    lock: lock::LockUi,
    secrets: secrets::SecretsUi,
    accounts: accounts::AccountsUi,
    // Findings.
    findings: findings::FindingsUi,
    verify: verification::VerifyUi,
    /// The form for a finding written by hand.
    manual: Option<manual_finding::Form>,
    /// Session profiles (the Sessions view, and the pickers).
    profiles: sessions::SessionsUi,
    /// The session profile Replay sends with (empty: none).
    replay_profile: String,
    fuzzer: fuzzer::FuzzerUi,
    dashboard: dashboard::DashboardUi,
    pools: pools::PoolsUi,
    scope: scope::ScopeUi,
    sitemap: sitemap::SiteMapUi,
    active: active::ActiveUi,
    smuggler: smuggler::SmugglerUi,
    dom: dom::DomUi,
    live: browser::BrowserUi,
    page: page_state::PageUi,
    pauses: pauses::PauseUi,
    upload: upload::UploadUi,
    apiwb: api::ApiUi,
    transform: transform::TransformUi,
    /// Replay: expand transform tags in the request when sending.
    replay_transform: bool,
    mine: mine::MineUi,
    access: access::AccessUi,
    playbooks: playbooks::PlaybooksUi,
    console: console::ConsoleUi,
    stepper: stepper::StepperUi,
    together: together::Together,
    notes: notes::NotesUi,
    decoder: decoder::DecoderUi,
    ws: websockets::WsUi,
    imports: imports::ImportsUi,
    crawl: crawl::CrawlUi,
    discover: discover::DiscoverUi,
    search: search::SearchUi,
    seq: sequencer::SequencerUi,
    cmp: compare::CompareUi,
    collab: collaborator::CollabUi,
    logger: logger::LoggerUi,
    workflows: workflows::WorkflowsUi,
    /// The "Run workflow" right-click menu catalogue, loaded on connect.
    workflow_menu: workflow_menu::Menu,
    /// The live feedback panel for a run started from a right-click menu.
    run_panel: Option<workflow_run_panel::RunPanel>,
    extensions: extensions::ExtensionsUi,
    market: marketplace::MarketUi,
    /// The open settings form of an extension.
    ext_form: Option<ext_settings::Form>,
    ext_views: ext_views::ExtViews,
    /// Filled extension cells (History columns and status items).
    ext_cells: ext_cells::ExtCells,
    /// The result of an extension context action, shown in a modal.
    ext_action: Option<pb::ExtensionCommandReply>,
    /// What the daemon offers: tabs and context actions.
    modules: crate::modules::Modules,
    org: organizer::OrganizerUi,
    highlight: highlighter::HighlightUi,
    proxy_settings: proxy_settings::ProxySettingsUi,
    network: network::NetworkUi,
    auth: auth::AuthUi,
    js: jsminer::JsUi,
    /// The script taken apart in the JS Miner view.
    unpack: Option<js_unpack::Unpack>,
    /// The Components (vuln) view's state.
    vuln: vuln::VulnUi,
    /// The payload library for the "Insert payload" menu (built-in groups
    /// and loaded extensions'), loaded once from the daemon.
    payload_library: std::rc::Rc<crate::editor::PayloadLibrary>,
    /// Whether the payload library has been asked for yet this connection.
    payload_library_asked: bool,
}

/// A project as people write it: its path, or the address of a remote one.
fn project_shown(e: &Endpoint) -> String {
    match e.local_project() {
        Some(p) => oxytalon_api::host::shown(p),
        None => e.label(),
    }
}

/// The last part of a project's path or address, cut to fit the status.
fn short_project(shown: &str) -> String {
    const MAX: usize = 24;
    let name = shown
        .rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or(shown);
    if name.chars().count() <= MAX {
        return name.to_string();
    }
    name.chars().take(MAX - 1).chain(['…']).collect()
}

fn window_title(project: Option<&str>) -> String {
    let app = concat!("OxyTalon ", env!("OXYTALON_VERSION"));
    match project {
        Some(p) => format!("{p} - {app}"),
        None => app.to_string(),
    }
}

/// Whether a held message is a request that gets a response.
fn gets_response(it: &pb::InterceptedItem) -> bool {
    it.direction == "request" && !it.websocket
}

impl App {
    pub fn new(ctx: &egui::Context, open: Option<Open>, view: View) -> std::io::Result<Self> {
        let wake_ctx = ctx.clone();
        let backend = Backend::new(move || wake_ctx.request_repaint())?;
        let config_path = config::config_path();
        let mut config = config_path.as_deref().map(Config::load).unwrap_or_default();
        let keymap = crate::keymap::Keymap::new(config.shortcuts.clone());
        let hist = history::HistoryUi::new(
            &config.history_columns,
            &config.history_header_columns,
            &config.history_ext_columns,
        );
        let mut history = History::default();
        history.headers = hist.header_cols.clone();
        let look = appearance::Look::from_config(&config);
        // Move an older file's colours to their theme before anything saves.
        look.store(&mut config);
        let mut app = App {
            title_bar: Default::default(),
            title: String::new(),
            other_server: None,
            encrypt_new: Some("chacha20-poly1305"),
            backend,
            config,
            config_path,
            project: None,
            project_input: String::new(),
            remote_input: String::new(),
            remote_bin_input: String::new(),
            conn: ConnState::Idle,
            view,
            appearance: appearance::AppearanceUi::new(look),
            keymap,
            shortcuts: Default::default(),
            palette: Default::default(),
            log: Log::default(),
            show_log: false,
            status: None,
            proxy: None,
            listen_input: String::new(),
            // A file on this machine, never in the daemon's project.
            ca_path_input: config::default_export_path("oxytalon-ca.pem")
                .display()
                .to_string(),
            browser_input: String::new(),
            browser_url_input: String::new(),
            browser_found: oxytalon_browser::find(None).map_err(|e| e.message),
            browsers: Vec::new(),
            history,
            filter_input: String::new(),
            focus_filter: false,
            filter_field: Default::default(),
            saved_filters: Default::default(),
            hist,
            filter_dialog: None,
            list_for_sitemap: false,
            selected_flow: None,
            detail: None,
            flow_view: flow_view::FlowView::new("detail-req", "detail-resp"),
            detail_key: None,
            scroll_to_selected: false,
            reveal_flow: None,
            reveal_quiet: false,
            menu: crate::menu::Menu::default(),
            customise: None,
            toolbars: crate::toolbars::Toolbars::default(),
            tb: Default::default(),
            queue: InterceptQueue::default(),
            icpt_filter_input: String::new(),
            focus_icpt_filter: false,
            icpt_responses: false,
            icpt_websockets: false,
            held_selected: None,
            held_item: None,
            held_editor: ByteEditor::new("held", false)
                .with_url_typing()
                .with_decoder_button()
                .with_pipes()
                .with_rules(),
            held_panes: Default::default(),
            held_pane_tabs: msg_panes::PaneTabs::new("held-pane"),
            panes_settings: Default::default(),
            pipes: Default::default(),
            replay_panes: Default::default(),
            replay_req_tabs: msg_panes::PaneTabs::new("replay-req-pane"),
            replay_resp_tabs: msg_panes::PaneTabs::new("replay-resp-pane"),
            panes_gen: 0,
            held_inspector: Default::default(),
            held_grpc: Default::default(),
            held_grpc_for: None,
            held_update_cl: true,
            held_decoded: false,
            places: Default::default(),
            proxy_pane: ProxyPane::Intercept,
            rules: Vec::new(),
            rule_presets: None,
            ws_rules: Vec::new(),
            rule_selected: None,
            ws_rule_selected: None,
            rule_dialog: None,
            sessions: Vec::new(),
            replay_selected: None,
            replay: None,
            replay_editor: ByteEditor::new("replay", false)
                .with_url_typing()
                .with_pane(crate::theme::MessagePane::Request)
                .with_decoder_button()
                .with_pipes()
                .with_rules()
                .with_tags_button()
                .with_method_change(),
            replay_sends: Default::default(),
            replay_closed: Vec::new(),
            replay_inspector: Default::default(),
            replay_grpc: Default::default(),
            replay_grpc_for: None,
            replay_versions: Default::default(),
            quick: Default::default(),
            replay_marked: Default::default(),
            replay_confirm_delete: None,
            replay_defaults: oxytalon_api::convert::replay_settings_to_pb(
                oxytalon_model::ReplaySettings::default(),
            ),
            replay_note: None,
            replay_timeout_s: 30,
            replay_sending: false,
            replay_tab: ReplayTab::Response,
            response_view: ByteEditor::new("replay-response", true)
                .with_pane(crate::theme::MessagePane::Response)
                .with_decoder_button()
                .with_pipes()
                .with_rules(),
            response_title: String::new(),
            response_shown: None,
            reflections: Default::default(),
            diff_a: String::new(),
            diff_b: String::new(),
            diff_request: false,
            diff_raw: false,
            diff_rows: Vec::new(),
            diff_title: String::new(),
            agent: agent::AgentUi::default(),
            lock: lock::LockUi::default(),
            secrets: secrets::SecretsUi::default(),
            accounts: accounts::AccountsUi::default(),
            findings: findings::FindingsUi::default(),
            verify: verification::VerifyUi::default(),
            manual: None,
            profiles: sessions::SessionsUi::default(),
            replay_profile: String::new(),
            fuzzer: fuzzer::FuzzerUi::default(),
            dashboard: dashboard::DashboardUi::default(),
            pools: pools::PoolsUi::default(),
            scope: scope::ScopeUi::default(),
            sitemap: sitemap::SiteMapUi::default(),
            active: active::ActiveUi::default(),
            smuggler: smuggler::SmugglerUi::default(),
            dom: dom::DomUi::default(),
            live: browser::BrowserUi::default(),
            page: page_state::PageUi::default(),
            pauses: pauses::PauseUi::default(),
            upload: upload::UploadUi::default(),
            apiwb: api::ApiUi::default(),
            transform: transform::TransformUi::default(),
            replay_transform: false,
            mine: mine::MineUi::default(),
            access: access::AccessUi::default(),
            playbooks: playbooks::PlaybooksUi::default(),
            console: console::ConsoleUi::default(),
            stepper: stepper::StepperUi::default(),
            together: together::Together::default(),
            notes: notes::NotesUi::default(),
            decoder: decoder::DecoderUi::default(),
            ws: websockets::WsUi::default(),
            imports: imports::ImportsUi::default(),
            crawl: crawl::CrawlUi::default(),
            discover: discover::DiscoverUi::default(),
            search: search::SearchUi::default(),
            seq: sequencer::SequencerUi::default(),
            cmp: compare::CompareUi::default(),
            collab: collaborator::CollabUi::default(),
            logger: logger::LoggerUi::default(),
            workflows: workflows::WorkflowsUi::default(),
            workflow_menu: workflow_menu::Menu::default(),
            run_panel: None,
            extensions: extensions::ExtensionsUi::default(),
            market: marketplace::MarketUi::default(),
            ext_form: None,
            ext_views: ext_views::ExtViews::default(),
            ext_cells: ext_cells::ExtCells::default(),
            ext_action: None,
            modules: crate::modules::Modules::default(),
            network: network::NetworkUi::default(),
            org: organizer::OrganizerUi::default(),
            highlight: highlighter::HighlightUi::default(),
            proxy_settings: proxy_settings::ProxySettingsUi::default(),
            auth: auth::AuthUi::default(),
            js: jsminer::JsUi::default(),
            unpack: None,
            vuln: vuln::VulnUi::default(),
            payload_library: std::rc::Rc::new(crate::editor::PayloadLibrary::default()),
            payload_library_asked: false,
        };
        let last = if app.config.last_was_remote {
            app.config
                .recent_remotes
                .first()
                .map(|r| Open::Remote(r.url.clone(), r.remote_bin.clone()))
        } else {
            // One server runs on a computer: be where it is, whoever
            // started it, not at the project that was open last.
            open.is_none()
                .then(|| app.backend.running_server())
                .flatten()
                .or_else(|| app.config.recent_projects.first().cloned())
                .map(Open::Local)
        };
        match open.or(last) {
            Some(Open::Local(p)) => app.open_project(p),
            Some(Open::Remote(url, bin)) => app.open_remote(&url, bin.as_deref()),
            None => app.view = View::Project,
        }
        app.menu = crate::menu::Menu::from_config(&app.config);
        app.toolbars = crate::toolbars::Toolbars::from_config(&app.config);
        app.apply_look(ctx);
        crate::keymap::set_active(ctx, &app.keymap);
        crate::panes::load(ctx, &app.config.pane_zoom);
        crate::editor::set_line_numbers(ctx, app.config.line_numbers);
        Ok(app)
    }

    /// Open a remote project (`ssh://...`); the daemon there is started over
    /// ssh when none runs.
    fn open_remote(&mut self, url: &str, remote_bin: Option<&str>) {
        self.remote_input = url.to_string();
        self.remote_bin_input = remote_bin.unwrap_or_default().to_string();
        let endpoint = match Endpoint::remote(url, remote_bin) {
            Ok(e) => e,
            Err(e) => {
                self.view = View::Project;
                self.log.error("open remote", e);
                return;
            }
        };
        let label = endpoint.label();
        self.config
            .touch_remote(&label, remote_bin.filter(|b| !b.trim().is_empty()));
        if let Some(path) = &self.config_path
            && let Err(e) = self.config.save(path)
        {
            self.log.error(
                "config",
                ApiError::local(format!("{}: {e}", path.display())),
            );
        }
        self.reset_project_state();
        self.project = Some(endpoint.clone());
        self.backend.open(endpoint, true);
    }

    fn open_project(&mut self, p: PathBuf) {
        let endpoint = Endpoint::local(&p);
        let p = endpoint.local_project().unwrap_or(&p).to_path_buf();
        self.project_input = p.display().to_string();
        self.config.touch(&p);
        if let Some(path) = &self.config_path
            && let Err(e) = self.config.save(path)
        {
            self.log.error(
                "config",
                ApiError::local(format!("{}: {e}", path.display())),
            );
        }
        self.reset_project_state();
        self.project = Some(endpoint.clone());
        self.backend.open(endpoint, true);
    }

    fn reset_project_state(&mut self) {
        self.other_server = None;
        self.status = None;
        self.proxy = None;
        self.history = History::default();
        self.history.headers = self.hist.header_cols.clone();
        self.hist.selection.clear();
        self.hist.anchor = None;
        self.selected_flow = None;
        self.detail = None;
        self.detail_key = None;
        self.flow_view = flow_view::FlowView::new("detail-req", "detail-resp");
        self.replay_versions.clear();
        self.queue = InterceptQueue::default();
        self.rules.clear();
        self.ws_rules.clear();
        self.rule_selected = None;
        self.ws_rule_selected = None;
        self.rule_dialog = None;
        self.held_selected = None;
        self.held_item = None;
        self.sessions.clear();
        self.quick = Default::default();
        self.replay_marked.clear();
        self.replay_confirm_delete = None;
        self.replay_selected = None;
        self.replay = None;
        self.replay_sends.clear();
        self.response_shown = None;
        self.diff_rows.clear();
        self.agent = agent::AgentUi::default();
        self.dashboard = dashboard::DashboardUi::default();
        self.findings = findings::FindingsUi::default();
        self.verify = verification::VerifyUi::default();
        self.scope = scope::ScopeUi::default();
        self.sitemap_reset();
        self.profiles = sessions::SessionsUi::default();
        self.ws = websockets::WsUi::default();
        self.imports_reset();
        self.crawl_reset();
        self.discover_reset();
        self.sequencer_reset();
        self.compare_reset();
        self.collab_reset();
        self.logger_reset();
        self.organizer_reset();
        self.workflows_reset();
        self.stepper_reset();
        self.together = together::Together::default();
        self.notes_reset();
        self.search_reset();
        self.extensions_reset();
        self.market = marketplace::MarketUi::default();
        self.live = browser::BrowserUi::default();
        self.page.forget();
        self.pauses = pauses::PauseUi::default();
        self.ext_form = None;
        self.modules.reset();
        self.ext_views.reset();
        self.network_reset();
        self.replay_profile.clear();
        self.secrets = secrets::SecretsUi::default();
    }

    // ---- Messages from the backend ------------------------------------

    fn handle(&mut self, msg: Msg) {
        match msg {
            Msg::Conn(c) => {
                if c == ConnState::Connected {
                    self.other_server = None;
                    self.log.info("connected to the daemon");
                    self.reload_all();
                }
                if let ConnState::Failed(e) = &c {
                    self.log.error("connect", e.clone());
                }
                // Only there can it be unlocked.
                if matches!(c, ConnState::Locked(_)) && !matches!(self.conn, ConnState::Locked(_)) {
                    self.secrets = secrets::SecretsUi::default();
                    self.view = View::Project;
                }
                self.conn = c;
            }
            Msg::Passphrase { wrong, answer } => self.lock.asked(wrong, answer),
            Msg::PassphraseDone(e) => {
                self.lock.answered(e);
                self.backend.lock_status();
            }
            Msg::Event(e) => self.on_event(e),
            Msg::Reply(r) => self.on_reply(r),
            Msg::Error { op, err } => self.on_error(op, err),
        }
    }

    fn reload_all(&mut self) {
        self.network_reset();
        self.backend.get_modules();
        // The extension list drives History columns and status items (and
        // the Extensions view), so fetch it once on connect, not only when
        // that view opens.
        self.extensions.mark_listing();
        self.backend.list_extensions();
        self.ext_cells.clear();
        self.lock.ask_when_locked = true;
        self.secrets.reload();
        self.accounts = accounts::AccountsUi::default();
        self.backend.status();
        self.backend.proxy_status();
        // Whether recording is paused (top bar), and the project's History
        // default for refused flows.
        self.proxy_settings.logging_reset();
        self.backend.proxy_logging();
        // The defined pools drive the scan forms' pool picker, so load them on
        // connect, not only when the Project or Dashboard view opens.
        self.backend.resource_pools();
        self.restart_history(self.history.oldest_first);
        self.queue.clear();
        self.backend.get_intercept();
        self.backend.list_intercepted();
        self.backend.list_rules();
        self.backend.list_ws_rules();
        self.backend.list_replay();
        self.backend.replay_defaults();
        if let Some(id) = self.replay_selected {
            self.backend.get_replay(id);
        }
        self.agent_reload();
        self.findings_reload();
        self.fuzzer_reload();
        self.scope_changed();
        if self.view == View::SiteMap {
            self.sitemap_reload();
        }
        self.sessions_reload();
        // The "Run workflow" right-click menus read this catalogue.
        self.backend.workflow_menu();
    }

    fn on_event(&mut self, e: pb::Event) {
        use pb::event::Kind as K;
        let Some(kind) = e.kind else { return };
        self.agent_event(&e.actor, &kind);
        self.findings_event(&kind);
        self.collab_event(&kind);
        self.logger_event();
        self.organizer_event(&kind);
        self.sitemap_event(&kind);
        self.sessions_event(&kind);
        match kind {
            K::FlowRecorded(f) => self.history.on_flow_recorded(f.id),
            K::Saved(s) => self.saved_by(&e.actor, s),
            K::OpenChanged(_) => self.together.ask(),
            K::HighlightRulesChanged(_) => self.highlight_rules_changed(),
            K::InterceptRulesChanged(_) => self.intercept_rules_changed(),
            K::CaChanged(_) => self.ca_changed(),
            K::SessionChanged(_) | K::OrganizerChanged(_) => {}
            K::NotesChanged(_) => self.notes_changed(),
            K::DomLeadsChanged(c) => self.browser_leads_changed(c.new),
            K::FlowSourcesKnown(k) => {
                self.history.on_sources(&k.flows);
                if let Some(id) = self.selected_flow
                    && k.flows.iter().any(|f| f.id == id)
                {
                    let offset = self.flow_view.offset;
                    self.backend
                        .get_flow(id, offset, VIEW_BYTES, FlowPurpose::Detail);
                }
            }
            K::ModulesChanged(_) => {
                self.backend.get_modules();
                self.backend.get_module_loadable();
                self.backend.list_extensions();
                // An update can change what a cell command returns.
                self.ext_cells.clear();
            }
            K::InterceptHeld(h) => {
                self.queue.on_held(&h);
                if self.held_selected.is_none() && self.queue.contains(h.id) {
                    self.select_held(h.id);
                }
            }
            K::InterceptReleased(r) => {
                self.queue.on_released(r.id);
                let next = self.quick.on_released(&self.queue, r.id);
                if self.held_selected == Some(r.id) {
                    if r.action == "abandoned" {
                        self.log.info(format!(
                            "held message {} abandoned: the client went away",
                            r.id
                        ));
                    }
                    self.held_selected = None;
                    self.held_item = None;
                    if let Some(n) = next {
                        self.select_held(n);
                    }
                }
            }
            // That of others is theirs.
            K::InterceptChanged(c) if !self.queue.is_ours(&c.person) => {}
            K::InterceptChanged(c) => {
                self.queue.settings = pb::InterceptSettings {
                    enabled: c.enabled,
                    filter: c.filter.clone(),
                    responses: c.responses,
                    websockets: c.websockets,
                    person: c.person,
                };
                self.icpt_filter_input = c.filter.unwrap_or_default();
                self.icpt_responses = c.responses;
                self.icpt_websockets = c.websockets;
            }
            // Several listeners can run: ask for the whole picture.
            K::ProxyStarted(_) | K::ProxyStopped(_) => {
                self.backend.proxy_status();
                self.backend.status();
                self.proxy_listeners_changed();
            }
            K::ProxyListenersChanged(_) => self.proxy_listeners_changed(),
            K::ProxyLoggingChanged(_) => self.backend.proxy_logging(),
            K::ResponseModsChanged(_) => self.response_mods_changed(),
            K::ProxyConnectionChanged(_) => {
                if self.proxy_settings.loaded() {
                    self.backend.proxy_connection();
                }
            }
            K::EngagementOpened(_) | K::WorkingScopeChanged(_) | K::SystemScopeChanged(_) => {
                self.backend.status();
                self.scope_changed();
            }
            K::ShuttingDown(_) => self.log.info("the daemon is shutting down"),
            K::Lagged(l) => {
                self.log
                    .info(format!("missed {} events; refreshing", l.missed));
                self.history.mark_stale();
                self.backend.list_intercepted();
                self.agent_reload();
                self.fuzzer_reload();
            }
            K::MatchReplaceChanged(_) => {
                self.backend.list_rules();
            }
            K::WsMatchReplaceChanged(_) => {
                self.backend.list_ws_rules();
            }
            // See `agent_event`.
            K::ApprovalRequested(_)
            | K::ApprovalDecided(_)
            | K::AgentPolicyChanged(_)
            | K::ServerActivity(_) => {}
            // See `findings_event`.
            K::FindingRaised(_)
            | K::FindingChanged(_)
            | K::CheckChanged(_)
            | K::SuppressRulesChanged(_) => {}
            K::ResourcePoolsChanged(_) => self.backend.resource_pools(),
            K::JobUpdated(u) => {
                self.fuzzer_event(&u);
                self.api_authz_event(&u);
            }
            // See `collab_event`.
            K::OastInteraction(_) => {}
            K::SavedSearchesChanged(_) | K::SearchAlert(_) => self.search_changed(),
        }
    }

    fn on_reply(&mut self, r: Reply) {
        match r {
            Reply::Lock(s) => self.lock_state(Some(s)),
            Reply::Status(s) => {
                self.lock_state(s.lock.clone());
                self.status = Some(*s);
                self.scope_on_status();
            }
            Reply::Proxy(p) => {
                if p.running {
                    self.listen_input = p.listen.clone();
                }
                self.proxy = Some(p);
            }
            Reply::Page(req, reply) => self.history.on_page(&req, reply),
            Reply::PageError(req, err) => {
                if err.code != "invalid_argument" {
                    self.log.error("QueryFlows", err.clone());
                }
                self.history.on_error(req.generation, err, req.newer);
            }
            Reply::Flow(FlowPurpose::Detail, f) => {
                if Some(f.id) == self.selected_flow {
                    if f.original_request.is_none() && f.original_response.is_none() {
                        self.flow_view.req.original = false;
                        self.flow_view.resp.original = false;
                    }
                    if self.ext_may_have_flow_views()
                        && self.ext_views.flow_views.as_ref().map(|(i, _)| *i) != Some(f.id)
                    {
                        self.backend.ext_flow_views(f.id);
                    }
                    if self.modules.shows("highlighter")
                        && self.flow_view.extracted.as_ref().map(|(i, _)| *i) != Some(f.id)
                    {
                        self.backend.list_extracts(pb::ListExtractsRequest {
                            flow_id: Some(f.id),
                            limit: 200,
                            ..Default::default()
                        });
                    }
                    self.detail = Some(*f);
                    self.detail_key = None;
                }
            }
            Reply::Flow(FlowPurpose::ReplayResponse, f) => {
                if Some(f.id) == self.response_shown {
                    self.replay_sends.arrived(&f);
                    self.response_title = flow_title(&f);
                    let unpack = self.replay_options().unpack_compressed;
                    let bytes = f
                        .response
                        .clone()
                        .map(|m| response_bytes(m, unpack))
                        .unwrap_or_default();
                    self.response_view.set(bytes);
                }
            }
            Reply::Intercept(s) => {
                self.icpt_filter_input = s.filter.clone().unwrap_or_default();
                self.icpt_responses = s.responses;
                self.icpt_websockets = s.websockets;
                self.queue.on_settings(s);
            }
            Reply::InterceptList(items) => {
                self.queue.on_list(items);
                if self.held_selected.is_none()
                    && let Some(first) = self.queue.items.first().map(|i| i.id)
                {
                    self.select_held(first);
                }
            }
            Reply::InterceptItem(it) => {
                if Some(it.id) == self.held_selected {
                    self.held_editor
                        .set(held_bytes(&it, self.held_decoded).to_vec());
                    self.held_item = Some(it);
                }
            }
            Reply::Released(it, action) => {
                self.log
                    .info(format!("{action} held {} #{}", it.direction, it.id));
            }
            Reply::ReleasedMany(n, gone, drop) => self.released_many(n, gone, drop),
            Reply::Rules(rules) => {
                self.rules = rules;
            }
            Reply::RulePresets(p) => self.rule_presets = Some(p),
            Reply::WsRules(rules) => {
                self.ws_rules = rules;
            }
            Reply::RuleDone(what) => {
                self.log.info(format!("rule {what}"));
                match self.proxy_pane {
                    ProxyPane::WsRules => self.backend.list_ws_rules(),
                    _ => self.backend.list_rules(),
                }
            }
            Reply::ReplaySessions(s) => self.sessions = s,
            Reply::ReplayCreated(s) => self.replay_created(s),
            Reply::ReplayPasted(s, notes) => {
                for n in notes {
                    self.log.info(format!("pasted request: {n}"));
                }
                self.replay_created(s);
            }
            Reply::ReplaySession(r) => {
                let same = self
                    .replay
                    .as_ref()
                    .and_then(|x| x.session.as_ref())
                    .map(|s| s.id)
                    == r.session.as_ref().map(|s| s.id);
                if let Some(s) = &r.session
                    && Some(s.id) == self.replay_selected
                {
                    // Keep unsaved edits when only the send list changed.
                    self.replay_versions.ensure(&s.request);
                    if same && self.replay_editor.is_modified() {
                        self.replay_editor.set_saved(&s.request);
                    } else if !same || self.replay_editor.bytes() != s.request {
                        self.replay_editor.set(s.request.clone());
                    }
                    self.replay = Some(*r);
                }
            }
            Reply::ReplaySaved(s) => {
                if Some(s.id) == self.replay_selected {
                    self.replay_editor.set_saved(&s.request);
                }
                self.log.info(format!("saved replay session {}", s.name));
            }
            Reply::ReplayClosed(list) => self.replay_closed = list,
            Reply::ReplayDeleted(id) => {
                self.replay_marked.remove(&id);
                if self.replay_selected == Some(id) {
                    self.replay_selected = None;
                    self.replay = None;
                    self.replay_sends.clear();
                }
                self.backend.list_replay();
            }
            Reply::ReplaySent(r) => {
                self.replay_sending = false;
                // The new send's response goes with the draft. What was saved
                // comes with the session below: edits made meanwhile stay.
                self.replay_sends.clear();
                let flow = r.flow.clone().unwrap_or_default();
                self.log.info(format!(
                    "sent: flow #{} {}",
                    flow.id,
                    match (flow.status, &flow.error) {
                        (Some(s), _) => format!("status {s}"),
                        (None, Some(e)) => format!("error: {e}"),
                        _ => "no response".into(),
                    }
                ));
                self.response_shown = Some(flow.id);
                self.response_title = summary_title(&flow);
                let unpack = r.settings.as_ref().is_some_and(|s| s.unpack_compressed);
                self.response_view.set(
                    r.response
                        .clone()
                        .map(|m| response_bytes(m, unpack))
                        .unwrap_or_default(),
                );
                let hops = r.redirect_flows.len();
                self.replay_note = match (&r.redirect_note, hops) {
                    (Some(n), _) => Some(format!("Redirect not followed: {n}")),
                    (None, 0) => None,
                    (None, n) => Some(format!(
                        "Followed {n} redirect{}: flows {} → #{}",
                        if n == 1 { "" } else { "s" },
                        r.redirect_flows
                            .iter()
                            .map(|id| format!("#{id}"))
                            .collect::<Vec<_>>()
                            .join(" → "),
                        flow.id
                    )),
                };
                if let Some(n) = &self.replay_note {
                    self.log.info(n.clone());
                }
                self.replay_tab = ReplayTab::Response;
                // Next diff: previous send against this one.
                self.diff_a = std::mem::take(&mut self.diff_b);
                self.diff_b = flow.id.to_string();
                if let Some(id) = self.replay_selected {
                    self.backend.get_replay(id);
                }
                self.backend.list_replay();
            }
            Reply::ReplayNote(s) => {
                if let Some(cur) = self.replay.as_mut().and_then(|r| r.session.as_mut())
                    && cur.id == s.id
                {
                    cur.note.clone_from(&s.note);
                }
                if let Some(cur) = self.sessions.iter_mut().find(|x| x.id == s.id) {
                    cur.note = s.note;
                }
            }
            Reply::ReplayOptions(s) => {
                if let Some(r) = &mut self.replay
                    && let Some(cur) = &mut r.session
                    && cur.id == s.id
                {
                    cur.settings = s.settings.clone();
                }
                self.log.info(format!(
                    "replay session {}: {}",
                    s.name,
                    if s.settings.is_some() {
                        "options saved"
                    } else {
                        "back to the project defaults"
                    }
                ));
            }
            Reply::ReplayDefaults(d, changed) => {
                self.replay_defaults = d;
                if changed {
                    self.log.info("saved the project's default replay options");
                }
            }
            Reply::Diff(d) => {
                self.diff_title = format!("{} of #{} (left) vs #{} (right)", d.side, d.a, d.b);
                self.diff_rows = diff::rows(&d);
                self.replay_tab = ReplayTab::Diff;
            }
            Reply::Info(s) => self.log.info(s),
            Reply::FlowsMarked(ids, h, c) => {
                self.history_marked(&ids, h.as_deref(), c.as_deref());
                self.notes_flows_marked();
            }
            Reply::Copy(text, what) => {
                self.hist.copy = Some(text);
                self.log.info(what);
            }
            Reply::OpenInBrowser(v) => self.opened_in_browser(&v),
            Reply::BrowserOpened(l) => {
                self.log.info(format!(
                    "opened {} (pid {}) with proxy {}{}{}{}; profile {}",
                    l.browser.name,
                    l.pid,
                    l.proxy,
                    if l.proxy_started {
                        " (started for it)"
                    } else {
                        ""
                    },
                    if l.linked {
                        ""
                    } else {
                        ", without the DevTools link (is the oxytalon binary an older version?)"
                    },
                    l.isolation
                        .as_ref()
                        .map(|by| format!(", isolated by {by}"))
                        .unwrap_or_default(),
                    l.profile_dir.display()
                ));
                for n in &l.isolation_notes {
                    self.log.info(format!("isolated browser: {n}"));
                }
                self.browsers.push(*l);
                self.backend.proxy_status();
            }
            Reply::BrowserClosed(pid, r) => {
                self.browsers.retain(|b| b.pid != pid);
                match r {
                    Ok(e) => match e.cleanup_error {
                        None => self.log.info(format!("browser {pid} exited; its profile was removed")),
                        Some(why) => self.log.info(format!(
                            "browser {pid} exited; its profile could not be removed yet (the next launch retries): {why}"
                        )),
                    },
                    Err(e) => self.log.error("OpenBrowser", e),
                }
            }
            Reply::OtherServer(p) => {
                self.other_server = Some((p, false));
                self.view = View::Project;
            }
            Reply::OtherStopped(e) => {
                self.other_server = None;
                self.backend.open(e, true);
            }
            Reply::Initialised(p) => {
                self.log.info(format!("initialised {}", p.display()));
                self.open_project(p);
            }
            Reply::RemoteInitialised(e) => {
                self.log.info(format!("initialised {}", e.label()));
                self.project = Some(e.clone());
                self.backend.open(e, true);
            }
            r @ (Reply::ScopeChecked(_)
            | Reply::WorkingScopeSet(_)
            | Reply::EngagementOpened(_)) => self.scope_reply(r),
            r @ (Reply::SiteMap(..) | Reply::TemplateScan(_)) => self.sitemap_reply(r),
            Reply::ResourcePools(p) => self.pools.on_pools(&p),
            r @ (Reply::InterceptRules(_)
            | Reply::CaInfo(..)
            | Reply::ProxyListeners(_)
            | Reply::ProxyLogging(_)
            | Reply::ResponseMods(_)
            | Reply::ProxyConnection(_)
            | Reply::PwnFox(_)
            | Reply::CollabEverywhere(_)
            | Reply::ProjectDefaults(_)) => self.proxy_settings_reply(r),
            r @ (Reply::HighlightRules(_)
            | Reply::HighlightTest(_)
            | Reply::Extracts(..)
            | Reply::HighlightApplied(..)) => self.highlight_reply(r),
            r @ (Reply::ActiveScan(_) | Reply::ActiveRules(..)) => self.active_reply(r),
            r @ (Reply::SmuggleScan(_) | Reply::SmuggleTechniques(_)) => self.smuggle_reply(r),
            r @ (Reply::UploadScan(_) | Reply::UploadTechniques(_)) => self.upload_reply(r),
            Reply::DomScan(j) => self.dom_reply(*j),
            Reply::Dom(kind, v) => self.dom_read_reply(kind, *v),
            r @ (Reply::Api(..) | Reply::ApiUndocumented(_)) => self.api_reply(r),
            r @ (Reply::TransformTags(_) | Reply::TransformExpanded(..)) => self.transform_reply(r),
            r @ (Reply::MineScan(_)
            | Reply::MinerInputs(_)
            | Reply::MinerQueue(..)
            | Reply::MinerAutoSet(_)
            | Reply::MinerQueueCleared(_)) => self.mine_reply(r),
            Reply::AccessScan(_) => self.access_reply(r),
            r @ (Reply::Approvals(_)
            | Reply::Approval(_)
            | Reply::Decided(_)
            | Reply::AgentPolicy(_)
            | Reply::AgentFeed(..)) => self.agent_reply(r),
            r @ (Reply::Findings(_)
            | Reply::Finding(_)
            | Reply::FindingUpdated(_)
            | Reply::FindingsDiff(_)
            | Reply::PassiveStatus(_)) => self.findings_reply(r),
            Reply::DashFindings(r) => self.dashboard.on_findings(&r),
            Reply::PayloadLibrary(lib) => self.payload_library = std::rc::Rc::from(lib),
            r @ (Reply::FuzzBase(_)
            | Reply::JobStarted(_)
            | Reply::Jobs(_)
            | Reply::OlderJobs(_)
            | Reply::JobsDeleted(_)
            | Reply::Job(_)
            | Reply::JobResults(..)
            | Reply::Flow(FlowPurpose::JobResult, _)
            | Reply::FuzzClusters(..)) => self.fuzzer_reply(r),
            r @ (Reply::Sessions(_)
            | Reply::SessionSaved(_)
            | Reply::SessionDeleted(_)
            | Reply::MacroRun(_)
            | Reply::CheckRun(_)) => self.sessions_reply(r),
            r @ (Reply::WsConnections(_) | Reply::WsMessages(..) | Reply::WsReplayed(_)) => {
                self.ws_reply(r)
            }
            r @ (Reply::Imports(_) | Reply::Import(_) | Reply::Imported(_)) => {
                self.imports_reply(r)
            }
            r @ (Reply::CrawlStarted(_)
            | Reply::CrawlJobs(_)
            | Reply::CrawlJob(_)
            | Reply::CrawlPages(..)
            | Reply::BrowserCrawlSettings(_)) => self.crawl_reply(r),
            r @ (Reply::DiscoverStarted(_)
            | Reply::DiscoverJobs(_)
            | Reply::DiscoverJob(_)
            | Reply::DiscoverHits(..)
            | Reply::Wordlists(..)) => self.discover_reply(r),
            r @ (Reply::SeqStarted(_)
            | Reply::SeqJobs(_)
            | Reply::SeqJob(_)
            | Reply::SeqTokens(..)
            | Reply::SeqAnalysis(..)
            | Reply::SeqFlow(..)) => self.sequencer_reply(r),
            r @ (Reply::Compared(_) | Reply::CompareFlowLabel(..)) => self.compare_reply(r),
            r @ (Reply::OastStatus(_)
            | Reply::OastConfigured(_)
            | Reply::OastMinted(_)
            | Reply::OastPayloads(_)
            | Reply::OastInteractions(..)) => self.collab_reply(r),
            r @ (Reply::LogPage(..) | Reply::LogTrace(..)) => self.logger_reply(r),
            Reply::Workflow(r) => self.workflows_reply(r),
            r @ (Reply::Auth(..) | Reply::AuthRedirectScan(_)) => self.auth_reply(r),
            Reply::Flow(FlowPurpose::Auth, f) => self.auth_from_flow(*f),
            Reply::Flow(FlowPurpose::GraphqlScan, f) => self.graphql_scan_from_flow(*f),
            Reply::Flow(FlowPurpose::DomScan, f) => self.dom_from_flow(*f),
            Reply::GraphqlScan(j) => self.graphql_scan_reply(*j),
            r @ (Reply::Js(..) | Reply::JsMapFetch(_) | Reply::JsChunkFetch(_)) => {
                self.jsminer_reply(r)
            }
            Reply::Vuln(kind, v) => self.vuln_reply(kind, *v),
            Reply::ModuleLoadable(l) => self.modules.loadable = Some(l),
            Reply::Network(s) => self.network_reply(s),
            Reply::Extensions(l) => {
                self.hist.set_ext_titles(&l);
                self.extensions.set(l);
                self.market.changed();
            }
            Reply::ExtensionCommand(r) => self.extensions.set_run(r),
            Reply::ExtAction(r) => self.ext_action = Some(r),
            Reply::DecoderTransform(seq, result) => self.decoder.on_transform(seq, result),
            Reply::ExtCell(key, result) => self.ext_cells.on_reply(key, result),
            Reply::ExtView(r) => self.ext_views.on_reply(*r),
            Reply::ExtFlowViews(id, v) => self.ext_views.flow_views = Some((id, v)),
            Reply::ExtFindingViews(id, v) => self.ext_views.finding_views = Some((id, v)),
            Reply::ExtensionLog(id, lines) => self.extensions.set_log(id, lines),
            Reply::Modules(m) => {
                self.modules.set(m);
                // A view whose module went away: back to History.
                if let Some(id) = view_id(self.view)
                    && !self.modules.shows(id)
                {
                    self.view = View::History;
                }
                // Extensions may have changed, so their payload groups may
                // have too: load the library again the next time it is shown.
                self.payload_library_asked = false;
                // A new connection sends this too: its own external tools.
                self.pipes.forget();
            }
            r @ (Reply::OrgList(..)
            | Reply::OrgOverview(_)
            | Reply::OrgItem(_)
            | Reply::OrgChanged(_)
            | Reply::OrgSaved(_)) => self.organizer_reply(r),
        }
    }

    fn on_error(&mut self, op: &'static str, err: ApiError) {
        // The person closed the question, which said what was wrong.
        if op == "Unlock" && matches!(err.code.as_str(), "locked" | "permission_denied") {
            return;
        }
        if op == "SendReplay" {
            self.replay_sending = false;
            // A refused send is still recorded: show it in the send list.
            if let Some(id) = self.replay_selected {
                self.backend.get_replay(id);
            }
            self.backend.list_replay();
        }
        self.ws_error(op, &err);
        self.imports_error(op, &err);
        self.agent_error(op);
        self.scope_error(op, &err);
        self.sessions_error(op);
        self.session_auth_error(op, &err.message);
        if self.crawl_error(op, &err) {
            return;
        }
        if self.discover_error(op, &err) {
            return;
        }
        if self.sequencer_error(op, &err) {
            return;
        }
        if self.compare_error(op, &err) {
            return;
        }
        if self.organizer_error(op, &err) {
            return;
        }
        if self.logger_error(op, &err) {
            return;
        }
        if self.workflows_error(op, &err) {
            return;
        }
        if self.network_error(op, &err) {
            return;
        }
        if op == "GetModules" {
            // An older daemon without the registry: show everything.
            self.modules.reset();
            self.ext_views.reset();
            return;
        }
        if self.collab_error(op, &err) {
            return;
        }
        if self.templates_error(op, &err) {
            return;
        }
        if self.access_error(op, &err) {
            return;
        }
        if self.active_error(op, &err) {
            return;
        }
        if self.smuggle_error(op, &err) {
            return;
        }
        if self.upload_error(op, &err) {
            return;
        }
        if self.dom_error(op, &err) {
            return;
        }
        if self.api_error(op, &err) {
            return;
        }
        if self.transform_error(op, &err) {
            return;
        }
        if self.mine_error(op, &err) {
            return;
        }
        if self.auth_error(op, &err) {
            return;
        }
        if self.jsminer_error(op, &err) {
            return;
        }
        if self.vuln_error(op, &err) {
            return;
        }
        if self.fuzzer_error(op, &err) {
            return;
        }
        self.log.error(op, err);
    }

    // ---- Actions --------------------------------------------------------

    fn select_flow(&mut self, id: i64) {
        if self.selected_flow != Some(id) {
            self.select_flow_at(id, 0);
        }
    }

    /// Select a flow with its bodies shown from byte `offset`.
    fn select_flow_at(&mut self, id: i64, offset: u64) {
        if self.selected_flow == Some(id) && self.flow_view.offset == offset {
            return;
        }
        self.selected_flow = Some(id);
        self.detail = None;
        self.detail_key = None;
        self.flow_view.select();
        self.flow_view.offset = offset;
        self.backend
            .get_flow(id, offset, VIEW_BYTES, FlowPurpose::Detail);
    }

    fn select_held(&mut self, id: u64) {
        self.held_selected = Some(id);
        self.held_item = None;
        self.held_editor.set(Vec::new());
        self.backend.get_intercepted(id);
    }

    /// A replay session from the held request, as it is in the editor.
    fn held_to_replay(&mut self) {
        let Some(it) = &self.held_item else { return };
        let url = format!("{}://{}:{}", it.scheme, url_host(&it.host), it.port);
        self.backend.create_replay_raw(
            url,
            self.held_editor.bytes().to_vec(),
            it.http_version.clone(),
        );
    }

    /// Whether what is held is a request whose exact bytes are in the editor.
    fn held_is_sendable(&self) -> bool {
        let request = |i: &pb::InterceptedItem| i.direction == "request";
        !self.held_decoded && self.held_item.as_ref().is_some_and(request)
    }

    /// An Intruder attack on the held request, as it is in the editor.
    fn held_to_intruder(&mut self) {
        let Some(it) = &self.held_item else { return };
        let base = crate::client::FuzzBase {
            label: String::new(),
            url: format!("{}://{}:{}", it.scheme, url_host(&it.host), it.port),
            sni: None,
            http_version: it.http_version.clone(),
            request: self.held_editor.bytes().to_vec(),
        };
        self.fuzz_bytes(format!("held request #{}", it.id), base);
    }

    /// An Intruder attack on the request Replay shows, a past send or the
    /// draft.
    fn replay_to_intruder(&mut self) {
        let Some(s) = self.replay.as_ref().and_then(|r| r.session.clone()) else {
            return;
        };
        let t = s.target.unwrap_or_default();
        let label = match self.replay_sends.flow() {
            Some(flow) => format!("replay send #{flow} of {}", s.name),
            None => format!("replay session {} (#{})", s.name, s.id),
        };
        let base = crate::client::FuzzBase {
            label: String::new(),
            url: format!("{}://{}:{}", t.scheme, t.host, t.port),
            sni: t.sni,
            http_version: t.http_version,
            request: self.replay_request_shown().bytes().to_vec(),
        };
        self.fuzz_bytes(label, base);
    }

    /// Forward the held request on view, with its edits, and hold the
    /// response to it too.
    fn forward_and_hold_response(&mut self) {
        if self.held_item.as_ref().is_some_and(gets_response) {
            self.forward_selected_with(self.held_editor.is_modified(), true);
        }
    }

    fn forward_selected(&mut self, edited: bool) {
        self.forward_selected_with(edited, false);
    }

    fn forward_selected_with(&mut self, edited: bool, hold_response: bool) {
        let Some(id) = self.held_selected else { return };
        let Some(it) = &self.held_item else { return };
        // A WebSocket payload is held decompressed, with no framing to fix.
        let (update_cl, decoded) = match it.websocket {
            true => (false, false),
            false => (self.held_update_cl, self.held_decoded),
        };
        let raw = edited.then(|| self.held_editor.bytes().to_vec());
        self.backend.forward_with(pb::ForwardInterceptedRequest {
            id,
            raw,
            update_content_length: update_cl,
            decoded,
            hold_response,
        });
    }

    fn drop_selected(&mut self) {
        if let Some(id) = self.held_selected {
            self.backend.drop_held(id);
        }
    }

    /// Snapshot the replay editor's current bytes into the active version's
    /// history (dropping any redo tail), unless nothing changed.
    fn replay_snapshot(&mut self) {
        self.replay_versions.snapshot(self.replay_editor.bytes());
    }

    /// Move one snapshot back (undo) or forward (redo) in the active
    /// version's history; a change after navigating drops the redo tail.
    fn replay_navigate(&mut self, back: bool) {
        if let Some(restore) = self
            .replay_versions
            .navigate(self.replay_editor.bytes(), back)
        {
            self.replay_editor.load(restore);
        }
    }

    /// Park the current editor bytes in the active version and switch to
    /// version `k`.
    fn replay_switch_version(&mut self, k: usize) {
        if let Some(restore) = self.replay_versions.switch(self.replay_editor.bytes(), k) {
            self.replay_editor.load(restore);
        }
    }

    /// Clone the current request into a new version tab and switch to it.
    fn replay_new_version(&mut self) {
        if let Some(restore) = self.replay_versions.new_version(self.replay_editor.bytes()) {
            self.replay_editor.load(restore);
        }
    }

    /// Delete version `k` of the request (in this window only). Deleting the
    /// version being edited drops its unsaved edits and shows a neighbour.
    fn replay_delete_version(&mut self, k: usize) {
        if let Some(d) = self.replay_versions.delete(k) {
            if let Some(restore) = d.restore {
                self.replay_editor.load(restore);
            }
            self.log
                .info(format!("deleted request version {}", d.label));
        }
    }

    /// Ask to delete the marked sessions, or the selected one.
    fn replay_ask_delete(&mut self) {
        let mut ids: Vec<i64> = self.replay_marked.iter().copied().collect();
        if ids.is_empty() {
            ids.extend(self.replay_selected);
        }
        if !ids.is_empty() {
            self.replay_confirm_delete = Some(ids);
        }
    }

    /// The confirmation for deleting replay sessions, when asked.
    fn replay_delete_dialog(&mut self, ctx: &egui::Context) {
        let Some(ids) = self.replay_confirm_delete.clone() else {
            return;
        };
        let names: Vec<String> = ids
            .iter()
            .map(|id| {
                self.sessions
                    .iter()
                    .find(|s| s.id == *id)
                    .map(|s| s.name.clone())
                    .unwrap_or_else(|| format!("#{id}"))
            })
            .collect();
        let mut decided = None;
        let r = egui::Modal::new(egui::Id::unique("replay-delete")).show(ctx, |ui| {
            ui.set_width(crate::panes::z(460.0));
            ui.heading(if ids.len() == 1 {
                "Delete replay session?".to_string()
            } else {
                format!("Delete {} replay sessions?", ids.len())
            });
            let mut shown = names.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
            if names.len() > 8 {
                shown.push_str(&format!(" and {} more", names.len() - 8));
            }
            ui.label(RichText::new(shown).monospace());
            ui.label(
                RichText::new(if ids.len() == 1 {
                    "You can open it again from Closed, with its saved request and its sends; \
                     request versions not saved are lost. The flows it sent stay in History."
                } else {
                    "You can open them again from Closed, with their saved requests and sends; \
                     request versions not saved are lost. The flows they sent stay in History."
                })
                .weak(),
            );
            ui.add_space(crate::panes::z(6.0));
            ui.horizontal(|ui| {
                if ui
                    .button(RichText::new("Delete").color(RED))
                    .on_hover_text("Enter")
                    .clicked()
                    || ui.input(|i| i.key_pressed(Key::Enter))
                {
                    decided = Some(true);
                }
                if ui.button("Cancel").on_hover_text("Esc").clicked() {
                    decided = Some(false);
                }
            });
        });
        if r.should_close() {
            decided.get_or_insert(false);
        }
        match decided {
            Some(true) => {
                for id in ids {
                    self.backend.delete_replay(id);
                }
                self.replay_confirm_delete = None;
            }
            Some(false) => self.replay_confirm_delete = None,
            None => {}
        }
    }

    fn send_replay(&mut self) {
        let Some(id) = self.replay_selected else {
            return;
        };
        if self.replay_sending || self.replay.is_none() {
            return;
        }
        // Never send a request that is not the one on screen.
        if self.replay_draft_hidden("send") {
            return;
        }
        self.replay_snapshot();
        let req = self
            .replay_editor
            .is_modified()
            .then(|| self.replay_editor.bytes().to_vec());
        self.replay_sending = true;
        self.replay_note = None;
        self.backend.send_replay_with(
            id,
            req,
            // The session's options (or the project defaults) decide.
            false,
            self.replay_timeout_s.saturating_mul(1000),
            Some(self.replay_profile.clone()).filter(|p| !p.is_empty()),
            self.replay_transform,
        );
    }

    /// A past send is on view, so what acts on the draft waits (and says so).
    fn replay_draft_hidden(&mut self, what: &str) -> bool {
        let past = self.replay_sends.flow();
        if let Some(flow) = past {
            self.log.info(format!(
                "nothing to {what}: this is the past send #{flow}. Go back to the draft, or edit a copy"
            ));
        }
        past.is_some()
    }

    fn select_session(&mut self, id: i64) {
        if self.replay_selected != Some(id) {
            self.replay_selected = Some(id);
            self.replay = None;
            self.replay_note = None;
            self.replay_editor.set(Vec::new());
            self.replay_sends.clear();
            self.replay_versions.clear();
            self.response_shown = None;
            self.response_view.set(Vec::new());
            self.diff_a.clear();
            self.diff_b.clear();
            self.backend.get_replay(id);
        }
    }

    /// The History query: History's own filter input and settings, without
    /// flows scope refused when those are hidden. The Site map's flow list
    /// has its own query in `SiteMapUi::flow_filter`.
    fn history_query(&self) -> String {
        let settings = self.config.history_filter.query().unwrap_or_default();
        history_query(
            &crate::history_filter::combine(&self.filter_input, &settings),
            self.config.hide_out_of_scope,
            self.config.history_marked_only,
        )
    }

    fn save_config(&mut self) {
        if let Some(path) = &self.config_path
            && let Err(e) = self.config.save(path)
        {
            self.log.error(
                "config",
                ApiError::local(format!("{}: {e}", path.display())),
            );
        }
    }

    fn apply_filter(&mut self) {
        // While the Site map shows the shared list, its own flow query is
        // in force; History settings are saved and read when History opens.
        if self.view == View::SiteMap {
            return;
        }
        let q = self.history_query();
        self.start_history(q, self.history.oldest_first);
    }

    /// Apply the filter a person typed or picked, and remember it once the
    /// daemon accepts it.
    fn apply_typed_filter(&mut self) {
        self.filter_field.applied(&self.filter_input);
        self.apply_filter();
    }

    fn set_intercept(&mut self, enabled: bool) {
        let filter = self.icpt_filter_input.trim();
        self.backend.set_intercept(pb::InterceptSettings {
            enabled,
            filter: (!filter.is_empty()).then(|| filter.to_string()),
            responses: self.icpt_responses,
            websockets: self.icpt_websockets,
            person: None,
        });
    }

    /// The keys of the lists: they move through rows and cannot be changed.
    fn list_keys(&mut self, ctx: &egui::Context) {
        match self.view {
            View::History => {
                // Up, Down, Page Up, Page Down, Home and End move the
                // selection when no text field has focus.
                if let Some(nav) = crate::nav::read(ctx) {
                    self.history_nav(nav);
                }
                if ctx.memory(|m| m.focused().is_none())
                    && ctx.input(|i| i.key_pressed(Key::Escape))
                {
                    self.hist.selection.clear();
                }
            }
            View::Findings => self.findings_shortcuts(ctx),
            _ => {}
        }
    }

    // ---- Layout ---------------------------------------------------------

    /// A tab's label: its title, with a count or state where the view
    /// has one.
    fn tab_label(&self, view: View, title: &str) -> RichText {
        let count = |n: usize| {
            if n > 0 {
                format!("{title} ({n})")
            } else {
                title.to_string()
            }
        };
        match view {
            View::Proxy => RichText::new(count(self.queue.items.len())),
            View::Agent => self.agent_tab_label(title),
            View::Findings => self.findings_tab_label(title),
            View::Fuzzer => self.fuzzer_tab_label(title),
            View::Sessions => RichText::new(count(self.profiles.list.len())),
            View::Collaborator => RichText::new(count(self.collab.unseen as usize)),
            View::Search => RichText::new(count(self.search.unseen())),
            View::Browser if self.pauses.stopped() > 0 => {
                let text = RichText::new(format!("{title} (paused)"));
                match self.view == View::Browser {
                    true => text,
                    false => text.color(AMBER),
                }
            }
            View::Browser => RichText::new(count(self.live.unseen)),
            View::Marketplace => self.market_tab_label(title),
            _ => RichText::new(title),
        }
    }

    /// What a tab says about its view, with its key.
    fn tab_tip(&self, tab: &crate::modules::Tab) -> String {
        let id = format!("{}{}", crate::keymap::VIEW, tab.id);
        self.keymap.tip(&tab.hint, &id)
    }

    /// The place on screen now.
    fn place(&self) -> Place {
        Place {
            view: self.view,
            pane: (self.view == View::Proxy).then_some(self.proxy_pane),
            ext: if self.view == View::Extension {
                self.ext_views.current.clone()
            } else {
                None
            },
        }
    }

    fn go_to(&mut self, place: Place) {
        self.view = place.view;
        if let Some(pane) = place.pane {
            self.proxy_pane = pane;
        }
        if place.ext.is_some() {
            self.ext_views.current = place.ext;
        }
    }

    /// A place's name for people: the view's tab title, then the pane.
    fn place_title(&self, place: &Place) -> String {
        let id = match (&place.ext, view_id(place.view)) {
            (Some(ext), _) => ext.as_str(),
            (None, Some(id)) => id,
            (None, None) => "view",
        };
        let title = self
            .modules
            .tabs()
            .into_iter()
            .find(|t| t.id == id)
            .map(|t| t.title)
            .unwrap_or_else(|| id.to_string());
        match place.pane {
            Some(pane) => format!("{title} › {}", pane.title()),
            None => title,
        }
    }

    fn nav_back(&mut self, steps: usize) {
        self.places.visit(self.place());
        if let Some(p) = self.places.back(steps) {
            self.go_to(p);
        }
    }

    fn nav_forward(&mut self, steps: usize) {
        self.places.visit(self.place());
        if let Some(p) = self.places.forward(steps) {
            self.go_to(p);
        }
    }

    /// The mouse's back and forward buttons.
    fn mouse_nav(&mut self, ctx: &egui::Context) {
        let pressed = |b| ctx.input(|i| i.pointer.button_pressed(b));
        if pressed(egui::PointerButton::Extra1) {
            self.nav_back(1);
        } else if pressed(egui::PointerButton::Extra2) {
            self.nav_forward(1);
        }
    }

    /// The held message the menu's Forward and Drop act on: the one
    /// selected in Proxy > Intercept when it is still held, else the
    /// oldest in the queue.
    fn menu_held(&self) -> Option<u64> {
        let items = &self.queue.items;
        self.held_selected
            .filter(|id| items.iter().any(|it| it.id == *id))
            .or_else(|| items.first().map(|it| it.id))
    }

    /// Forward and Drop for the held message (`menu_held`), next to the
    /// Intercept switch: words, filled green and red, so they are not
    /// taken for the view history's ◀ ▶. `w` sets each one's width.
    fn held_buttons(&mut self, ui: &mut egui::Ui, w: Option<f32>) {
        let target = self.menu_held();
        let held = self.queue.items.len();
        let h = crate::panes::z(26.0);
        let size = |b: egui::Button<'static>| match w {
            Some(w) => b.min_size(Vec2::new(w, h)),
            None => b.min_size(Vec2::new(0.0, h)),
        };
        let fill = |c: Color32| {
            if target.is_some() {
                c
            } else {
                Color32::TRANSPARENT
            }
        };
        // The column is narrow: there the colours carry the difference.
        let (fwd_word, drop_word) = match w {
            Some(_) => ("Forward", "Drop"),
            None => ("Forward msg", "Drop msg"),
        };
        let label = if held > 1 && w.is_none() {
            format!("{fwd_word} ({held})")
        } else {
            fwd_word.to_string()
        };
        let fwd = size(
            egui::Button::new(RichText::new(label).strong().color(match target {
                Some(_) => Color32::BLACK,
                None => Color32::GRAY,
            }))
            .fill(fill(GREEN))
            .corner_radius(5.0),
        );
        let what = match target {
            Some(id) => format!("held message #{id}"),
            None => String::new(),
        };
        let r = ui
            .add_enabled_ui(target.is_some(), |ui| match w {
                Some(w) => ui.add_sized([w, h], fwd),
                None => ui.add(fwd),
            })
            .inner
            .on_hover_text(self.keymap.tip(
                &format!(
                    "Forward the {what} to its destination, with your edits if you made any in \
                     Proxy > Intercept"
                ),
                "held.forward",
            ))
            .on_disabled_hover_text("Nothing is held");
        if r.clicked() {
            self.forward_menu_held();
        }
        let drop = size(
            egui::Button::new(RichText::new(drop_word).strong().color(match target {
                Some(_) => Color32::BLACK,
                None => Color32::GRAY,
            }))
            .fill(fill(RED))
            .corner_radius(5.0),
        );
        if ui
            .add_enabled_ui(target.is_some(), |ui| match w {
                Some(w) => ui.add_sized([w, h], drop),
                None => ui.add(drop),
            })
            .inner
            .on_hover_text(self.keymap.tip(
                &format!("Drop the {what}: it never reaches its destination"),
                "held.drop",
            ))
            .on_disabled_hover_text("Nothing is held")
            .clicked()
            && let Some(id) = target
        {
            self.backend.drop_held(id);
        }
    }

    /// Forward the menu's held message: the selected one as it stands in
    /// the editor (edits included), another one unchanged.
    fn forward_menu_held(&mut self) {
        if let Some(id) = self.menu_held() {
            self.forward_held(id);
        }
    }

    /// Whether held message `id` is the one in the Intercept editor.
    fn held_loaded(&self, id: u64) -> bool {
        self.held_selected == Some(id) && self.held_item.as_ref().is_some_and(|it| it.id == id)
    }

    /// Forward held message `id`, with the edits made to it when it is the
    /// one in the Intercept editor.
    fn forward_held(&mut self, id: u64) {
        if self.held_loaded(id) {
            self.forward_selected(self.held_editor.is_modified());
        } else {
            self.backend.forward(id, None, false, false);
        }
    }

    /// The Back and Forward buttons, each `w` wide.
    fn nav_buttons(&mut self, ui: &mut egui::Ui, w: f32) {
        let size = Vec2::new(w, crate::panes::z(26.0));
        let back = self.places.back_list().next().map(|p| self.place_title(p));
        let fwd = self
            .places
            .forward_list()
            .next()
            .map(|p| self.place_title(p));
        let r = ui
            .add_enabled(back.is_some(), egui::Button::new("◀").min_size(size))
            .on_hover_text(match &back {
                Some(t) => format!(
                    "{}\nMouse back button; right-click for the list",
                    self.keymap.tip(&format!("Back to {t}"), "nav.back")
                ),
                None => "Back (nowhere to go yet)".into(),
            });
        if r.clicked() {
            self.nav_back(1);
        }
        self.nav_menu(&r, true);
        let r = ui
            .add_enabled(fwd.is_some(), egui::Button::new("▶").min_size(size))
            .on_hover_text(match &fwd {
                Some(t) => format!(
                    "{}\nMouse forward button; right-click for the list",
                    self.keymap.tip(&format!("Forward to {t}"), "nav.forward")
                ),
                None => "Forward (nowhere to go)".into(),
            });
        if r.clicked() {
            self.nav_forward(1);
        }
        self.nav_menu(&r, false);
    }

    /// Right-click on Back or Forward: the places it can jump to.
    fn nav_menu(&mut self, r: &egui::Response, back: bool) {
        let list: Vec<String> = if back {
            self.places
                .back_list()
                .map(|p| self.place_title(p))
                .collect()
        } else {
            self.places
                .forward_list()
                .map(|p| self.place_title(p))
                .collect()
        };
        if list.is_empty() {
            return;
        }
        let mut go = None;
        r.context_menu(|ui| {
            ui.label(RichText::new(if back { "Go back to" } else { "Go forward to" }).weak());
            for (i, title) in list.iter().enumerate() {
                if ui.button(title).clicked() {
                    go = Some(i + 1);
                    ui.close();
                }
            }
        });
        if let Some(steps) = go {
            if back {
                self.nav_back(steps);
            } else {
                self.nav_forward(steps);
            }
        }
    }

    /// History's Diff B: `id` is the right side; show the diff where the
    /// user chose (Replay's Diff tab, or the Comparer when its module is
    /// on).
    fn diff_b(&mut self, id: i64) {
        self.diff_b = id.to_string();
        let a = self.diff_a.trim().parse::<i64>().ok();
        if self.config.diff_opens == config::DiffOpens::Comparer
            && self.modules.has_action("compare.send_to")
        {
            self.compare_pair(a, id);
        } else {
            self.view = View::Replay;
            self.replay_tab = ReplayTab::Diff;
        }
    }

    /// Proxy, connection and the Appearance button, in reading order
    /// (left to right on top, top down in the sidebar).
    fn top_status(&mut self, ui: &mut egui::Ui) {
        let mut any = false;
        if self.proxy_settings.recording_paused() {
            ui.label(RichText::new("recording paused").color(AMBER))
                .on_hover_text("History logging is paused: the proxy forwards, nothing is stored (Proxy > Settings)");
            any = true;
        }
        if self.proxy.is_some() {
            self.proxy_button(ui);
            any = true;
        }
        any |= self.lock_status(ui);
        if any {
            status_separator(ui);
        }
        let (color, text) = match &self.conn {
            ConnState::Idle => (Color32::GRAY, "no project".to_string()),
            ConnState::Connecting => (AMBER, "connecting…".into()),
            ConnState::Starting => (AMBER, "starting daemon…".into()),
            ConnState::Connected => (
                GREEN,
                match &self.project {
                    Some(e) => format!("connected · {}", short_project(&project_shown(e))),
                    None => "connected".into(),
                },
            ),
            ConnState::Locked(_) => (AMBER, "locked · needs its key".into()),
            ConnState::Disconnected(_) => (RED, "daemon not running · retrying".into()),
            ConnState::Failed(_) if self.other_server.is_some() => {
                (RED, "another project's server runs".into())
            }
            ConnState::Failed(_) => (RED, "cannot start daemon".into()),
        };
        let r = ui.label(RichText::new(format!("● {text}")).color(color));
        match &self.conn {
            ConnState::Disconnected(why) => {
                r.on_hover_text(why);
            }
            ConnState::Failed(e) => {
                r.on_hover_text(e.to_string());
            }
            ConnState::Locked(k) => {
                r.on_hover_text(&k.problem);
            }
            ConnState::Connected => {
                if let Some(e) = &self.project {
                    r.on_hover_text(format!("The server of {}", project_shown(e)));
                }
            }
            _ => {}
        }
        status_separator(ui);
        if ui.layout().is_horizontal() {
            self.palette_and_appearance(ui);
        } else {
            ui.horizontal(|ui| self.palette_and_appearance(ui));
        }
    }

    fn palette_and_appearance(&mut self, ui: &mut egui::Ui) {
        if dictionary_button(ui, self.palette.is_open())
            .on_hover_text(self.keymap.tip(
                "Command Palette: find a view, action, flow or session by typing",
                "palette",
            ))
            .clicked()
        {
            self.open_palette(ui.ctx());
        }
        if ui
            .selectable_label(self.appearance.open, "Aa")
            .on_hover_text(self.keymap.tip(
                "Appearance: theme, colours, fonts and text sizes",
                "appearance",
            ))
            .clicked()
        {
            self.toggle_appearance();
        }
    }

    fn open_proxy_settings(&mut self) {
        self.view = View::Proxy;
        self.proxy_pane = ProxyPane::Settings;
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let errors = self.log.error_count();
            if ui
                .selectable_label(self.show_log, format!("Log ({errors} errors)"))
                .clicked()
            {
                self.show_log = !self.show_log;
            }
            ui.separator();
            if let Some(e) = self.log.last() {
                let text = format!(
                    "{} {}{}",
                    state::clock(e.at_ms),
                    if e.op.is_empty() {
                        String::new()
                    } else {
                        format!("{}: ", e.op)
                    },
                    e.text
                );
                let color = if e.error.is_some() {
                    RED
                } else {
                    ui.visuals().weak_text_color()
                };
                // Leave room for the shortcuts label; the full text is in
                // the tooltip and the log window.
                let w = (ui.available_width() - 90.0).max(50.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(w, ui.available_height()),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.add(egui::Label::new(RichText::new(&text).color(color)).truncate())
                            .on_hover_text(&text);
                    },
                );
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                self.ext_cells.status_bar(
                    ui,
                    &self.backend,
                    self.extensions.list().unwrap_or_default(),
                );
                if ui
                    .add(egui::Button::new(RichText::new("⌨ Shortcuts").weak()).frame(false))
                    .on_hover_text(self.keymap.tip(
                        "Every keyboard shortcut; click to see and change them",
                        "shortcuts",
                    ))
                    .clicked()
                {
                    self.open_shortcuts();
                }
            });
        });
    }

    fn log_window(&mut self, ctx: &egui::Context) {
        let mut open = self.show_log;
        egui::Window::new("Log")
            .open(&mut open)
            .default_size([720.0, 320.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink(false)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for e in &self.log.entries {
                            let color = if e.error.is_some() {
                                RED
                            } else {
                                ui.visuals().text_color()
                            };
                            ui.label(
                                RichText::new(format!(
                                    "{}  {:<20} {}",
                                    state::clock(e.at_ms),
                                    e.op,
                                    e.text
                                ))
                                .monospace()
                                .color(color),
                            );
                        }
                    });
            });
        self.show_log = open;
    }

    // ---- Project view ---------------------------------------------------

    fn project_view(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.heading("Project");
            ui.horizontal(|ui| {
                ui.label("Directory");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.project_input)
                        .desired_width(crate::panes::z(480.0))
                        .hint_text("path to an OxyTalon project"),
                );
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if (ui.button("Open").clicked() || enter) && !self.project_input.trim().is_empty() {
                    self.open_project(PathBuf::from(self.project_input.trim()));
                }
            });
            ui.horizontal(|ui| {
                ui.label("Remote (ssh)");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.remote_input)
                        .desired_width(crate::panes::z(480.0))
                        .hint_text("ssh://user@host[:port]/absolute/project/path"),
                )
                .on_hover_text(
                    "A project on another machine, reached with your ssh client (keys from ssh-agent \
                     or ~/.ssh/config; the host key must already be known). The daemon there is \
                     started over ssh when none runs. In a team, the address your lead gave you.",
                );
                ui.label("oxytalon there");
                ui.add(
                    egui::TextEdit::singleline(&mut self.remote_bin_input)
                        .desired_width(crate::panes::z(200.0))
                        .hint_text("oxytalon (on PATH)"),
                )
                .on_hover_text("The oxytalon binary on the remote host, if it is not on the PATH of ssh sessions");
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                if (ui.button("Open remote project").clicked() || enter)
                    && !self.remote_input.trim().is_empty()
                {
                    let url = self.remote_input.trim().to_string();
                    let bin = self.remote_bin_input.trim().to_string();
                    self.open_remote(&url, (!bin.is_empty()).then_some(bin.as_str()));
                }
            });
            if !self.config.recent_remotes.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Recent remote:");
                    let current = self.project.as_ref().filter(|e| e.remote_project().is_some()).map(|e| e.label());
                    for r in self.config.recent_remotes.clone() {
                        if ui
                            .selectable_label(current.as_deref() == Some(r.url.as_str()), &r.url)
                            .clicked()
                        {
                            self.open_remote(&r.url, r.remote_bin.as_deref());
                        }
                    }
                });
            }
            if !self.config.recent_projects.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Recent:");
                    for p in self.config.recent_projects.clone() {
                        if ui
                            .selectable_label(
                                self.project.as_ref().and_then(|e| e.local_project()) == Some(p.as_path()),
                                p.display().to_string(),
                            )
                            .clicked()
                        {
                            self.open_project(p);
                        }
                    }
                });
            }
            self.other_server_ui(ui);
            if let ConnState::Locked(k) = &self.conn {
                let k = k.clone();
                ui.separator();
                self.unlock_section(ui, &k);
                return;
            }
            ui.horizontal(|ui| {
                match &self.conn {
                    // The choice above says it.
                    ConnState::Failed(_) if self.other_server.is_some() => {}
                    ConnState::Failed(e) => {
                        ui.label(RichText::new(e.to_string()).color(RED));
                        let can_make = e.code == "not_found"
                            && !e.message.contains("remote binary")
                            && self.project.as_ref().is_some_and(|p| {
                                p.local_project().is_some() || p.can_start()
                            });
                        if can_make {
                            secrets::cipher_choice(ui, &mut self.encrypt_new).on_hover_text(
                                "Everything the new project stores is encrypted: traffic, notes, \
                                 Replay sessions. The key goes into the keychain of the computer \
                                 that holds the project, or into a file of yours there. Without \
                                 that key nobody can open the project. AEGIS is faster on a \
                                 processor with AES instructions, as nearly every PC and Mac \
                                 has, and much slower on one without.",
                            );
                        }
                        if e.code == "not_found"
                            && let Some(p) = self
                                .project
                                .as_ref()
                                .and_then(|e| e.local_project())
                                .map(|p| p.to_path_buf())
                            && ui
                                .button("Initialise project here")
                                .on_hover_text("Runs `oxytalon init` in this directory")
                                .clicked()
                        {
                            self.backend.init_project(p, self.encrypt_new);
                        }
                        if e.code == "not_found"
                            && !e.message.contains("remote binary")
                            && let Some(ep) = self
                                .project
                                .clone()
                                .filter(|e| e.remote_project().is_some() && e.can_start())
                            && ui
                                .button("Initialise remote project")
                                .on_hover_text("Runs `oxytalon init` on the remote host over ssh")
                                .clicked()
                        {
                            self.backend.init_remote(ep, self.encrypt_new);
                        }
                        if ui.button("Retry").clicked()
                            && let Some(p) = self.project.clone()
                        {
                            self.backend.open(p, true);
                        }
                    }
                    ConnState::Disconnected(why) => {
                        ui.label(RichText::new(format!("No daemon: {why}")).color(RED));
                        if self.project.as_ref().is_some_and(|e| e.can_start())
                            && ui.button("Start daemon").clicked()
                            && let Some(p) = self.project.clone()
                        {
                            self.backend.open(p, true);
                        }
                    }
                    other => {
                        ui.label(format!("Connection: {other:?}"));
                    }
                }
            });
            ui.separator();
            let Some(s) = self.status.clone() else {
                ui.label(RichText::new("No status yet.").weak());
                return;
            };
            egui::Grid::new("status-grid").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
                ui.label("Daemon");
                ui.label(format!("oxytalon {} · pid {} · up since {} UTC", s.version, s.pid, state::clock(s.started_ms)));
                ui.end_row();
                ui.label("Project");
                ui.label(&s.project);
                ui.end_row();
                ui.label("Engagement");
                match &s.engagement {
                    Some(e) => ui.label(
                        RichText::new(format!("#{} {} (by {}, opened {} UTC)", e.id, e.name, e.created_by, state::clock(e.created_ms))).strong(),
                    ),
                    None => ui.label(RichText::new("none: nothing is in scope until an engagement is opened (Open an engagement…, below)").color(AMBER)),
                };
                ui.end_row();
            });
            ui.separator();
            self.scope_section(ui);
            ui.separator();
            ui.heading("Proxy");
            ui.horizontal(|ui| {
                match self.proxy.as_ref().filter(|p| p.running) {
                    Some(p) => {
                        ui.label(RichText::new(format!("● listening on {}", listening(p))).color(GREEN));
                    }
                    None => {
                        ui.label(RichText::new("● stopped").weak());
                    }
                }
                if ui
                    .button("Proxy settings…")
                    .on_hover_text(
                        "Start and stop the proxy, its listeners, the CA certificate, \
                         History logging and the Network settings (resolution overrides, \
                         upstream proxies, TLS pass-through, client certificates) are in \
                         Proxy > Settings",
                    )
                    .clicked()
                {
                    self.open_proxy_settings();
                }
            });
            ui.separator();
            self.browser_section(ui);
            ui.separator();
            self.pools_section(ui);
            ui.separator();
            self.secrets_section(ui);
            ui.separator();
            self.team_section(ui);
            ui.separator();
            self.accounts_section(ui);
            ui.separator();
            self.modules_section(ui);
            ui.separator();
            self.extensions_section(ui);
        });
    }

    /// The project's modules: switch built-in ones on or off, and the
    /// protected loadable list.
    fn modules_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Modules");
        ui.label(
            RichText::new(
                "Built-in modules can be switched on or off for this project; their data is kept while \
                 off. Core modules are always on. \"Loadable\" is the project administrator's list: a \
                 module taken off it is off and cannot be switched on.",
            )
            .weak(),
        );
        if !self.modules.is_known() {
            ui.label(RichText::new("The daemon has not listed its modules.").weak());
            return;
        }
        if self.modules.loadable.is_none() && self.conn == ConnState::Connected {
            // Read once per connection; a failure shows as an error.
            self.modules.loadable = Some(pb::ModuleLoadable::default());
            self.backend.get_module_loadable();
        }
        let mut set: Option<(String, bool)> = None;
        let mut loadable_change: Option<(String, bool)> = None;
        egui::Grid::new("modules_grid")
            .striped(true)
            .num_columns(5)
            .show(ui, |ui| {
                ui.label(RichText::new("Module").strong());
                ui.label(RichText::new("On").strong());
                ui.label(RichText::new("Loadable").strong());
                ui.label(RichText::new("Kind").strong());
                ui.label(RichText::new("What it does").strong());
                ui.end_row();
                for m in self.modules.list() {
                    // Core modules are always on; extensions are switched
                    // in the Extensions section.
                    let core = m.kind == "core" || m.kind == "extension";
                    ui.label(&m.name).on_hover_text(&m.id);
                    let mut on = m.enabled;
                    let r =
                        ui.add_enabled(!core && m.loadable, egui::Checkbox::without_text(&mut on));
                    if r.changed() {
                        set = Some((m.id.clone(), on));
                    }
                    let mut loadable = m.loadable;
                    let r = ui
                        .add_enabled(!core, egui::Checkbox::without_text(&mut loadable))
                        .on_hover_text(
                            "Whether this module may be loaded in this project (people only)",
                        );
                    if r.changed() {
                        loadable_change = Some((m.id.clone(), loadable));
                    }
                    ui.label(&m.kind);
                    ui.label(RichText::new(&m.description).weak());
                    ui.end_row();
                }
            });
        if let Some((id, on)) = set {
            self.backend.set_module_enabled(id, on);
        }
        if let Some((id, loadable)) = loadable_change {
            let mut next = self.modules.loadable.clone().unwrap_or_default();
            next.denied.retain(|d| *d != id);
            if !loadable {
                next.denied.push(id);
            }
            self.backend.set_module_loadable(next);
        }
        if let Some(l) = self.modules.loadable.clone() {
            let mut unsigned = l.allow_unsigned;
            if ui
                .checkbox(&mut unsigned, "Allow unsigned extension bundles")
                .on_hover_text("Run extensions nobody signed, or signed by a publisher this project does not trust. Off by default.")
                .changed()
            {
                self.backend.set_module_loadable(pb::ModuleLoadable {
                    allow_unsigned: unsigned,
                    ..l
                });
            }
        }
    }

    /// Open the managed browser with the path and URL given in the Project
    /// view (empty: the browser found, and its start page).
    fn open_managed_browser(&self) {
        let url = self.browser_url_input.trim();
        self.open_managed_browser_at((!url.is_empty()).then(|| url.to_string()));
    }

    fn open_managed_browser_at(&self, url: Option<String>) {
        let path = self.browser_input.trim();
        self.backend.open_browser(
            (!path.is_empty()).then(|| PathBuf::from(path)),
            url,
            self.project.as_ref(),
            self.config.browser_isolated,
        );
    }

    fn browser_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Managed browser");
        ui.label(
            RichText::new(
                "A Chromium-family browser with a throwaway profile, using this project's proxy and trusting this \
                 project's certificates in that profile only. Your own browsers, the system proxy and trust stores \
                 are not changed; the profile is deleted when the browser exits. It is made for testing and is not a \
                 hardened everyday browser: Safe Browsing and component updates are off, so a hostile page meets less \
                 resistance than in your own browser.",
            )
            .weak(),
        );
        let isolate = ui
            .checkbox(
                &mut self.config.browser_isolated,
                "Isolated, for hostile targets",
            )
            .on_hover_text(
                "Runs the browser in a sandbox of the operating system (Linux, with bubblewrap): no files but the \
                 system's programs and its throwaway profile, no network but this project's proxy. Downloads are gone \
                 when it closes. Where that cannot be done, the browser does not open.",
            );
        if isolate.changed() {
            self.save_config();
        }
        ui.horizontal(|ui| {
            let connected = self.conn == ConnState::Connected;
            let open = ui
                .add_enabled(
                    connected && self.modules.has_action("browser.open"),
                    egui::Button::new(RichText::new("Open browser").strong()),
                )
                .on_hover_text("Starts the proxy on a free loopback port if it is not running");
            if open.clicked() {
                self.open_managed_browser();
            }
            ui.label("URL");
            ui.add(
                egui::TextEdit::singleline(&mut self.browser_url_input)
                    .desired_width(crate::panes::z(260.0))
                    .hint_text(oxytalon_browser::DEFAULT_URL),
            );
            ui.label("Browser");
            let hint = match &self.browser_found {
                Ok(b) => b.path.display().to_string(),
                Err(_) => "path to chrome, msedge, brave...".into(),
            };
            ui.add(
                egui::TextEdit::singleline(&mut self.browser_input)
                    .desired_width(crate::panes::z(360.0))
                    .hint_text(hint),
            )
            .on_hover_text(
                "Empty: $OXYTALON_BROWSER, else Google Chrome, Chromium, Microsoft Edge or Brave",
            );
        });
        egui::Grid::new("browser-grid")
            .num_columns(2)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                ui.label("Browser");
                if !self.browser_input.trim().is_empty() {
                    ui.label(format!("{} (given)", self.browser_input.trim()));
                } else {
                    match &self.browser_found {
                        Ok(b) => ui.label(format!("{} · {}", b.name, b.path.display())),
                        Err(e) => ui
                            .label(RichText::new(e.lines().next().unwrap_or("")).color(RED))
                            .on_hover_text(e.as_str()),
                    };
                }
                ui.end_row();
                ui.label("Proxy");
                match self.proxy.as_ref().filter(|p| p.running) {
                    Some(p) => {
                        let port = p.listen.rsplit(':').next().unwrap_or("");
                        ui.label(format!("{} (port {port})", p.listen))
                    }
                    None => ui.label(
                        RichText::new(
                            "not running: it starts on a free loopback port when the browser opens",
                        )
                        .weak(),
                    ),
                };
                ui.end_row();
            });
        for b in &self.browsers {
            ui.label(
                RichText::new(format!(
                    "● {}{} running · pid {} · proxy {} · profile {}",
                    b.browser.name,
                    if b.isolation.is_some() {
                        " (isolated)"
                    } else {
                        ""
                    },
                    b.pid,
                    b.proxy,
                    b.profile_dir.display()
                ))
                .color(GREEN),
            );
        }
    }

    // ---- History view ---------------------------------------------------

    fn history_view(&mut self, ui: &mut egui::Ui) {
        let failed = self.history.filter_error.is_some();
        if let Some(f) = self.filter_field.settled(self.history.is_loading(), failed)
            && crate::filter_recent::remember(&mut self.config.history_filters_recent, &f)
        {
            self.save_config();
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("Filter");
            let (r, act) = self.filter_field.show(
                ui,
                &mut self.filter_input,
                &self.config.history_filters_recent,
                |text| {
                    egui::TextEdit::singleline(text)
                        .id_salt("history-filter")
                        .desired_width(crate::panes::z(420.0))
                        .font(crate::fonts::code(13.0))
                        .hint_text("host:example.com AND status>=500   (Enter applies)")
                },
            );
            if self.focus_filter {
                r.request_focus();
                self.focus_filter = false;
            }
            self.filter_button(ui, crate::history_filter::Target::History);
            if let Some(f) = self.saved_filters_menu(ui) {
                self.filter_input = f;
                self.apply_typed_filter();
            }
            match act {
                Some(Act::Apply) => self.apply_typed_filter(),
                Some(Act::Forget(f)) => {
                    self.config.history_filters_recent.retain(|r| *r != f);
                    self.save_config();
                }
                Some(Act::ForgetAll) => {
                    self.config.history_filters_recent.clear();
                    self.save_config();
                }
                None => {}
            }
            if ui.button("Apply").clicked() {
                self.apply_typed_filter();
            }
            if ui.button("Clear").clicked() {
                self.filter_input.clear();
                self.apply_filter();
            }
            if ui
                .checkbox(&mut self.config.hide_out_of_scope, "Hide out of scope")
                .on_hover_text(
                    "Hide requests scope refused (browser background traffic, other sites). \
                     They stay on record; untick to see them.",
                )
                .changed()
            {
                self.save_config();
                self.apply_filter();
            }
            if ui
                .checkbox(&mut self.config.history_marked_only, "Marked only")
                .on_hover_text("Only flows with a highlight or a comment")
                .changed()
            {
                self.save_config();
                self.apply_filter();
            }
            ui.separator();
            ui.label(format!(
                "{} flows loaded{}",
                self.history.len(),
                if self.history.filter_error.is_some() {
                    " · filter error"
                } else if self.history.is_loading() {
                    " · loading…"
                } else if self.history.at_end() {
                    " · all"
                } else {
                    " · scroll for more"
                }
            ));
        });
        self.history_actions(ui);
        if let Some(e) = &self.history.filter_error {
            // Point at the error position under the applied query.
            let msg = e.message.clone();
            let pos = e.query_position();
            ui.horizontal(|ui| {
                ui.add_space(crate::panes::z(46.0));
                ui.vertical(|ui| {
                    if let Some(p) = pos {
                        let q = &self.history.query;
                        let caret: String = q.chars().take(p).map(|_| ' ').collect();
                        ui.label(RichText::new(q).monospace().color(RED));
                        ui.label(RichText::new(format!("{caret}^")).monospace().color(RED));
                    }
                    ui.label(RichText::new(format!("[invalid_argument] {msg}")).color(RED));
                });
            });
        }
        crate::panes::Pane::bottom("flow-detail")
            .resizable(true)
            .default_size(430.0)
            .min_size(120.0)
            .show(ui, |ui| {
                // Fill the panel, so it keeps its size while empty.
                ui.set_min_size(ui.available_size());
                self.flow_detail(ui)
            });
        crate::panes::rest(ui, "flow-detail", true, |ui| self.flow_table(ui));
    }

    /// The selected flow's actions, in rows of their own under the filter.
    /// Without a selection they are greyed out, so the table stays put.
    fn history_actions(&mut self, ui: &mut egui::Ui) {
        let selected = self.selected_flow;
        let id = selected.unwrap_or_default();
        let named = |before: &str, after: &str| match selected {
            Some(id) => format!("{before} #{id}{after}"),
            None => format!("{before}{after}"),
        };
        ui.add_enabled_ui(selected.is_some(), |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(named("Send", " to Replay"))
                    .on_hover_text(self.keymap.tip("A new Replay session", "flow.replay"))
                    .clicked()
                {
                    self.backend.create_replay(id);
                }
                if ui
                    .button(named("Fuzz", ""))
                    .on_hover_text("Load this request into Intruder")
                    .clicked()
                {
                    self.fuzz_flow(id);
                }
                if self.modules.has_action("stepper.send_to")
                    && ui
                        .button("Send to Stepper")
                        .on_hover_text("Add this request to a chain of requests that use values from earlier answers")
                        .clicked()
                {
                    self.stepper_from_flows(&[id]);
                }
                if self.modules.has_action("active.scan_flows")
                    && ui
                        .button("Active scan…")
                        .on_hover_text("Run the active-scan rules against this request")
                        .clicked()
                {
                    self.open_active_flow(id);
                }
                if self.modules.has_action("smuggle.scan_flows")
                    && ui
                        .button("Smuggle scan…")
                        .on_hover_text(
                            "Test this endpoint for HTTP request smuggling (CL.TE, TE.CL, \
                             TE.TE); intrusive",
                        )
                        .clicked()
                {
                    self.open_smuggle_flow(id);
                }
                if self.modules.has_action("dom.scan_flow")
                    && ui
                        .button("DOM scan…")
                        .on_hover_text(
                            "Scan this page URL for DOM XSS and client-side open redirection \
                             in a headless browser",
                        )
                        .clicked()
                {
                    self.open_dom_flow(id);
                }
                if self.modules.has_action("upload.scan_flow")
                    && ui
                        .button("Upload scan…")
                        .on_hover_text(
                            "Test this file-upload request for filter bypasses, filename \
                             traversal and OAST-confirmed execution; intrusive",
                        )
                        .clicked()
                {
                    self.open_upload_flow(id);
                }
                if self.modules.has_action("mine.flows")
                    && ui
                        .button("Mine params…")
                        .on_hover_text("Param Miner: find hidden parameters, headers and cookies")
                        .clicked()
                {
                    self.open_mine_flow(id);
                }
                if self.modules.has_action("auth.send_to")
                    && ui
                        .button("Auth workbench…")
                        .on_hover_text(
                            "Send this request to the Auth workbench, prefilled for a \
                             redirect-URI scan and OAuth/OIDC analysis",
                        )
                        .clicked()
                {
                    self.open_auth_flow(id);
                }
                if self.modules.has_action("api.show_flow")
                    && ui
                        .button("Show operation")
                        .on_hover_text(
                            "The API operation this request called (API workbench), or the \
                             undocumented route it reached",
                        )
                        .clicked()
                {
                    self.open_api_flow(id);
                }
                if self.modules.has_action("api.graphql_scan")
                    && ui
                        .button("GraphQL scan…")
                        .on_hover_text(
                            "Scan this request's URL as a GraphQL endpoint: limit checks, error \
                             leaks, schema fetch or recovery (API workbench)",
                        )
                        .clicked()
                {
                    self.open_graphql_scan_flow(id);
                }
                if self.modules.has_action("jsminer.analyze_flow")
                    && ui
                        .button("Show in JS Miner")
                        .on_hover_text(
                            "What JS Miner found in this response: the stored analysis, or \
                             an analysis on demand",
                        )
                        .clicked()
                {
                    self.open_js_flow(id);
                }
                if self.modules.has_action("jsminer.analyze_flow")
                    && ui
                        .button("Unpack JavaScript")
                        .on_hover_text(
                            "Split a bundle into its modules and decode the strings of \
                             obfuscated code",
                        )
                        .clicked()
                {
                    self.unpack_flow(id);
                }
                if ui
                    .button("Access check…")
                    .on_hover_text(
                        "Open the Access control view with this request: broken access \
                         control, horizontal IDOR and vertical privilege checks, with the \
                         verdicts in a matrix",
                    )
                    .clicked()
                {
                    self.open_access_flow(id);
                }
                if ui
                    .button("Diff A")
                    .on_hover_text(format!(
                        "Use #{id} as the left side of a diff; pick the right side with Diff B"
                    ))
                    .clicked()
                {
                    self.diff_a = id.to_string();
                }
                let opens = match self.config.diff_opens {
                    config::DiffOpens::Comparer if self.modules.has_action("compare.send_to") => {
                        "the Comparer"
                    }
                    _ => "Replay's Diff tab",
                };
                let b = ui.button("Diff B").on_hover_text(format!(
                    "Use #{id} as the right side and show the diff in {opens} \
                     (right-click to choose where)"
                ));
                if b.clicked() {
                    self.diff_b(id);
                }
                b.context_menu(|ui| {
                    ui.label(RichText::new("Show History's diffs in").weak());
                    let before = self.config.diff_opens;
                    ui.radio_value(
                        &mut self.config.diff_opens,
                        config::DiffOpens::Replay,
                        "Replay ▸ Diff",
                    )
                    .on_hover_text("Both flows' exact bytes side by side");
                    ui.add_enabled_ui(self.modules.has_action("compare.send_to"), |ui| {
                        ui.radio_value(
                            &mut self.config.diff_opens,
                            config::DiffOpens::Comparer,
                            "Comparer",
                        )
                        .on_hover_text(
                            "Word and structure diff, with timestamps, request ids and \
                             tokens ignored",
                        )
                        .on_disabled_hover_text("The Comparer module is off for this project");
                    });
                    if self.config.diff_opens != before {
                        self.save_config();
                        ui.close();
                    }
                });
            });
        });
    }

    /// Move History's selection (also the Site map's flow list) by a key.
    fn history_nav(&mut self, nav: crate::nav::Nav) {
        let pos = self
            .selected_flow
            .and_then(|id| self.history.rows.iter().position(|r| r.id == id));
        let next = nav.target(pos, self.history.len(), self.hist.page);
        if let Some(r) = next.and_then(|n| self.history.row(n)).map(|r| r.id) {
            self.hist.selection = std::collections::BTreeSet::from([r]);
            self.hist.anchor = Some(r);
            self.select_flow(r);
            self.scroll_to_selected = true;
        }
    }

    fn flow_table(&mut self, ui: &mut egui::Ui) {
        use history::{COLS, ColRef};
        self.history_header_removal();
        self.history_ext_removal();
        let density = self.appearance.applied.layout.history_rows;
        let text_h = ui.fonts_mut(|f| f.row_height(&crate::fonts::code(12.5)));
        let rh = density.row_height(row_h(), text_h);
        let cols: Vec<ColRef> = self.hist.visible();
        // An order whose column is no longer shown would be a riddle.
        let shown = |c: &ColRef| {
            let sort = self.hist.sort_of(*c);
            sort.is_some_and(|(sort, _)| sort == self.history.sort)
        };
        if self.history.sorted() && !cols.iter().any(shown) {
            self.history.sort.clear();
            self.restart_history(false);
        }
        let (header, head_resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), row_h() + 4.0),
            Sense::click(),
        );
        history::columns_popup(&head_resp).show(|ui| self.history_columns_menu(ui));
        ui.painter()
            .rect_filled(header, 0.0, ui.visuals().faint_bg_color);
        let mut x = header.left();
        for &i in &cols {
            let cellr = Rect::from_min_size(
                egui::pos2(x, header.top()),
                Vec2::new(crate::panes::z(self.hist.width(i)), header.height()),
            );
            let sort = self.hist.sort_of(i);
            let sorted = sort.as_ref().is_some_and(|(s, _)| *s == self.history.sort);
            let r = ui.interact(cellr, ui.scope_id().with(("head", i)), Sense::click());
            let title = if sorted {
                format!(
                    "{} {}",
                    self.hist.title(i),
                    if self.history.oldest_first {
                        "▲"
                    } else {
                        "▼"
                    }
                )
            } else {
                self.hist.title(i)
            };
            ui.painter().with_clip_rect(cellr).text(
                cellr.left_center() + Vec2::new(6.0, 0.0),
                Align2::LEFT_CENTER,
                title,
                crate::fonts::body(13.0),
                ui.visuals().strong_text_color(),
            );
            let click = match &sort {
                None => "An extension fills this column, so it can't be sorted",
                Some((s, _)) if s.is_empty() => "Click: newest or oldest first",
                Some(_) => "Click: sort by it, again: the other way round, again: newest first",
            };
            let r = r.on_hover_text(format!(
                "{}. {click}. Right-click: choose columns",
                self.hist.help(i)
            ));
            if r.clicked() {
                self.sort_history(i);
            }
            history::columns_popup(&r).show(|ui| self.history_columns_menu(ui));
            let handle =
                Rect::from_x_y_ranges(cellr.right() - 3.0..=cellr.right() + 3.0, cellr.y_range());
            let h = ui
                .interact(handle, ui.scope_id().with(("resize", i)), Sense::drag())
                .on_hover_cursor(egui::CursorIcon::ResizeColumn);
            if h.drag_started() {
                self.hist.resize_from = self.hist.width(i);
            }
            if h.dragged()
                && let (Some(origin), Some(pos)) = (
                    ui.input(|inp| inp.pointer.press_origin()),
                    h.interact_pointer_pos(),
                )
            {
                // Stored at 100%: the drag is divided by the pane's zoom.
                let by = (pos.x - origin.x) / crate::panes::scale();
                *self.hist.width_mut(i) = (self.hist.resize_from + by).max(30.0);
            }
            ui.painter().vline(
                cellr.right(),
                cellr.y_range(),
                ui.visuals().widgets.noninteractive.bg_stroke,
            );
            x += crate::panes::z(self.hist.width(i));
        }
        let total = self.history.len();
        if total == 0 {
            self.hist.unseen = 0;
            if self.history.at_end()
                && let Some(id) = self.reveal_flow.take()
            {
                self.scroll_to_selected = false;
                if !self.reveal_quiet {
                    self.log.info(format!(
                        "flow #{id} is not in the History list: the filter hides it"
                    ));
                }
            }
            ui.add_space(crate::panes::z(12.0));
            ui.label(
                RichText::new(if self.history.is_loading() {
                    "Loading…"
                } else if self.history.filter_error.is_some() {
                    "Fix the filter and press Enter."
                } else {
                    "No flows yet. Start the proxy (Proxy > Settings) and send traffic through it."
                })
                .weak(),
            );
            return;
        }
        let widths: Vec<f32> = cols
            .iter()
            .map(|c| crate::panes::z(self.hist.width(*c)))
            .collect();
        let mut clicked = None;
        let mut area = egui::ScrollArea::vertical()
            .auto_shrink(false)
            .id_salt("flows");
        // Packed as the Appearance window's density says; the theme's gap
        // comes back after the list.
        let gap = ui.spacing().item_spacing.y;
        ui.spacing_mut().item_spacing.y = density.row_gap(gap);
        let row_total = rh + ui.spacing().item_spacing.y;
        let list_top = ui.cursor().top();
        let (offset_key, max_key) = (
            ui.scope_id().with("flows-offset"),
            ui.scope_id().with("flows-max-offset"),
        );
        let (mut cur, mut max) = ui.ctx().data(|d| {
            (
                d.get_temp::<f32>(offset_key).unwrap_or(0.0),
                d.get_temp::<f32>(max_key).unwrap_or(0.0),
            )
        });
        // A zoom changed the row height: stay on the same rows.
        let rows = crate::panes::rows(ui, "flows", rh);
        if let Some(r) = rows.ratio {
            cur *= r;
            max *= r;
            area = rows.area(area);
        }
        // Follow new flows only at the list's live end (the top when newest
        // first, the bottom when oldest first), like a terminal; elsewhere
        // the rows in view stay put and a button counts what arrived.
        // In the order of a column new flows come in anywhere: the rows in
        // view stay, except at the top, where the list starts.
        let sorted = self.history.sorted();
        let oldest = self.history.oldest_first && !sorted;
        let at_live_end = if oldest {
            self.history.at_end() && cur >= max - row_total / 2.0
        } else {
            cur <= row_total / 2.0
        };
        let added = self.history.take_live_added();
        // The offset this frame starts at, if the code moves it.
        let mut set: Option<f32> = None;
        if std::mem::take(&mut self.hist.to_start) {
            set = Some(0.0);
            self.hist.unseen = 0;
        } else if self.hist.to_live_end {
            self.hist.to_live_end = false;
            set = Some(if oldest {
                total as f32 * row_total
            } else {
                0.0
            });
            self.hist.unseen = 0;
        } else if at_live_end {
            self.hist.unseen = 0;
            if oldest && added > 0 {
                set = Some(total as f32 * row_total);
            }
        } else if sorted {
            self.hist.unseen = 0;
            if added > 0
                && let Some((id, was)) = self.hist.top_row
                && let Some(now) = self.history.rows.iter().position(|r| r.id == id)
            {
                set = Some(cur + (now as f32 - was as f32) * row_total);
            }
        } else if added > 0 {
            self.hist.unseen += added;
            if !oldest {
                // Rows came in above the view: move with them.
                set = Some(cur + added as f32 * row_total);
            }
        }
        self.hist.page = crate::nav::page_rows(ui.available_height(), row_total);
        let mut page_for_reveal = false;
        if self.scroll_to_selected {
            self.scroll_to_selected = false;
            if let Some(pos) = self
                .selected_flow
                .and_then(|id| self.history.rows.iter().position(|r| r.id == id))
            {
                self.reveal_flow = None;
                let h = ui.available_height();
                let top = pos as f32 * row_total;
                // Where the view is once the moves above are made.
                let now = set.unwrap_or(cur);
                if top < now || top + row_total > now + h {
                    set = Some((top + row_total / 2.0 - h / 2.0).max(0.0));
                }
            } else if let Some(id) = self.reveal_flow {
                match history::reveal_step(&self.history, id) {
                    history::Reveal::Page => {
                        page_for_reveal = true;
                        self.scroll_to_selected = true;
                    }
                    history::Reveal::Wait => self.scroll_to_selected = true,
                    history::Reveal::Missing(why) => {
                        self.reveal_flow = None;
                        if !self.reveal_quiet {
                            self.log
                                .info(format!("flow #{id} is not in the History list: {why}"));
                        }
                    }
                }
            }
        }
        if let Some(y) = set {
            area = area.vertical_scroll_offset(y);
        }
        let out = area.show_rows(ui, rh, total, |ui, range| {
            crate::nav::note_list(ui.ctx(), ui.clip_rect());
            self.history.want_more = range.end + 50 >= total;
            let text_color = ui.visuals().text_color();
            let weak_color = ui.visuals().weak_text_color();
            for i in range {
                let Some(row) = self.history.row(i).cloned() else {
                    break;
                };
                let (rect, resp) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), rh), Sense::click());
                let painter = ui.painter();
                let mark = row.highlight.as_deref().and_then(history::mark_color);
                // The Highlighter's colour, when the person set none: a
                // lighter fill and no stripe.
                let auto = if mark.is_none() {
                    row.auto_highlight.as_deref().and_then(history::mark_color)
                } else {
                    None
                };
                if self.history_is_selected(row.id) {
                    painter.rect_filled(rect, 0.0, ui.visuals().selection.bg_fill);
                } else if let Some(c) = mark {
                    let a = if resp.hovered() { 0.45 } else { 0.30 };
                    painter.rect_filled(rect, 0.0, c.gamma_multiply(a));
                } else if let Some(c) = auto {
                    let a = if resp.hovered() { 0.32 } else { 0.18 };
                    painter.rect_filled(rect, 0.0, c.gamma_multiply(a));
                } else if resp.hovered() {
                    painter.rect_filled(rect, 0.0, ui.visuals().widgets.hovered.weak_bg_fill);
                } else if i % 2 == 1 {
                    painter.rect_filled(rect, 0.0, ui.visuals().faint_bg_color);
                }
                if let Some(c) = mark {
                    let stripe = Rect::from_min_size(rect.min, Vec2::new(4.0, rect.height()));
                    painter.rect_filled(stripe, 0.0, c);
                }
                if resp.clicked() {
                    clicked = Some((row.id, ui.input(|i| i.modifiers)));
                }
                // Right-click outside the selection acts on that row alone.
                if resp.secondary_clicked() && !self.hist.selection.contains(&row.id) {
                    self.hist.selection.clear();
                }
                let mut hover = Vec::new();
                if let Some(e) = &row.error {
                    hover.push(format!("error: {e}"));
                }
                if let Some(c) = &row.comment {
                    hover.push(format!("comment: {c}"));
                }
                let resp = if hover.is_empty() {
                    resp
                } else {
                    resp.on_hover_text(hover.join("\n"))
                };
                let mut x = rect.left();
                for (n, &c) in cols.iter().enumerate() {
                    let cellr = Rect::from_min_size(
                        egui::pos2(x, rect.top()),
                        Vec2::new(widths[n] - 4.0, rh),
                    );
                    if let ColRef::Ext(i) = c {
                        let (ext, col) = self.hist.ext_col(i);
                        let show = self.ext_cells.column(&self.backend, &ext, &col, row.id);
                        ext_cells::paint_cell(painter, cellr, &show, text_color, weak_color);
                    } else {
                        let color = match c {
                            ColRef::Builtin(b) if COLS[b].col == history::Col::Status => {
                                status_color(row.status, row.error.is_some(), text_color)
                            }
                            _ => text_color,
                        };
                        painter.with_clip_rect(cellr).text(
                            cellr.left_center() + Vec2::new(6.0, 0.0),
                            Align2::LEFT_CENTER,
                            self.hist.cell(&row, c),
                            crate::fonts::code(12.5),
                            color,
                        );
                    }
                    x += widths[n];
                }
                let id = row.id;
                resp.context_menu(|ui| {
                    if self.history_bulk_menu(ui, id) {
                        return;
                    }
                    if ui.button(format!("Send #{id} to Replay")).clicked() {
                        self.backend.create_replay(id);
                        ui.close();
                    }
                    if ui
                        .button(format!("Send #{id} to Intruder"))
                        .on_hover_text("Load this request into Intruder as a new attack")
                        .clicked()
                    {
                        self.fuzz_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("stepper.send_to")
                        && ui
                            .button(format!("Send #{id} to Stepper"))
                            .on_hover_text(
                                "Add it to a chain of requests; select several requests first to link their values",
                            )
                            .clicked()
                    {
                        self.stepper_from_flows(&[id]);
                        ui.close();
                    }
                    if self.modules.has_action("active.scan_flows")
                        && ui.button(format!("Active scan #{id}…")).clicked()
                    {
                        self.open_active_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("smuggle.scan_flows")
                        && ui.button(format!("Smuggle scan #{id}…")).clicked()
                    {
                        self.open_smuggle_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("dom.scan_flow")
                        && ui.button(format!("DOM scan #{id}…")).clicked()
                    {
                        self.open_dom_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("upload.scan_flow")
                        && ui.button(format!("Upload scan #{id}…")).clicked()
                    {
                        self.open_upload_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("mine.flows")
                        && ui.button(format!("Mine params #{id}…")).clicked()
                    {
                        self.open_mine_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("auth.send_to")
                        && ui
                            .button(format!("Send #{id} to Auth workbench"))
                            .on_hover_text(
                                "Prefill the Auth workbench for a redirect-URI scan and \
                                 OAuth/OIDC analysis",
                            )
                            .clicked()
                    {
                        self.open_auth_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("api.show_flow")
                        && ui
                            .button(format!("Show operation of #{id}"))
                            .on_hover_text("The API operation this request called (API workbench)")
                            .clicked()
                    {
                        self.open_api_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("api.graphql_scan")
                        && ui
                            .button(format!("GraphQL scan of #{id}…"))
                            .on_hover_text("Scan this request's URL as a GraphQL endpoint")
                            .clicked()
                    {
                        self.open_graphql_scan_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("jsminer.analyze_flow")
                        && ui.button(format!("Show #{id} in JS Miner")).clicked()
                    {
                        self.open_js_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("jsminer.analyze_flow")
                        && ui
                            .button(format!("Unpack the JavaScript of #{id}"))
                            .clicked()
                    {
                        self.unpack_flow(id);
                        ui.close();
                    }
                    if ui
                        .button(format!("Send #{id} to Sequencer"))
                        .on_hover_text("Test the randomness of a token this request gets")
                        .clicked()
                    {
                        self.sequencer_from_flow(id);
                        ui.close();
                    }
                    if self.modules.has_action("compare.send_to")
                        && ui
                            .button(format!("Send #{id} to Comparer"))
                            .on_hover_text(
                                "Compare its response with others, or send it as other identities",
                            )
                            .clicked()
                    {
                        self.compare_from_flow(id);
                        ui.close();
                    }
                    if ui
                        .button(format!("OAST payload for #{id}…"))
                        .on_hover_text(
                            "Mint a Collaborator payload tied to this request, to put in it",
                        )
                        .clicked()
                    {
                        self.collab_from_flow(id);
                        ui.close();
                    }
                    if ui
                        .button(format!("Trace #{id} in Logger"))
                        .on_hover_text(
                            "Who sent it, what the pipeline changed, the response, the analysis \
                             and the findings",
                        )
                        .clicked()
                    {
                        self.logger_trace_flow(id);
                        ui.close();
                    }
                    if ui
                        .button(format!("Save #{id} to Organizer…"))
                        .on_hover_text("File it as evidence: a collection, tags, a note")
                        .clicked()
                    {
                        self.organizer_save_form(organizer::SaveTarget::Flow(id));
                        ui.close();
                    }
                    if ui
                        .button(format!("Add #{id} to note…"))
                        .on_hover_text("Write about it in a note, with a link back to it")
                        .clicked()
                    {
                        self.add_to_note(vec![Ref::flow(id)], None);
                        ui.close();
                    }
                    if ui
                        .button(format!("Record finding from #{id}…"))
                        .on_hover_text("Write down what it shows, for Findings and the report")
                        .clicked()
                    {
                        self.record_finding_form(id, None);
                        ui.close();
                    }
                    self.workflow_run_submenu(ui, workflow_menu::Target::Flow(id));
                    ui.separator();
                    self.history_row_menu(ui, &row);
                    ui.separator();
                    self.scope_menu(ui, &row.host, u16::try_from(row.port).unwrap_or(0));
                });
            }
        });
        if page_for_reveal {
            self.history.want_more = true;
        }
        ui.spacing_mut().item_spacing.y = gap;
        let max_offset = (out.content_size.y - out.inner_rect.height()).max(0.0);
        ui.ctx().data_mut(|d| {
            d.insert_temp(offset_key, out.state.clamped_offset().y);
            d.insert_temp(max_key, max_offset);
        });
        rows.shown(ui, out.state.clamped_offset().y);
        let top = (out.state.clamped_offset().y / row_total) as usize;
        self.hist.top_row = self.history.row(top).map(|r| (r.id, top));
        if self.hist.unseen > 0 {
            let n = self.hist.unseen;
            let text = if oldest {
                format!("↓ {n} new")
            } else {
                format!("↑ {n} new")
            };
            let at = Rect::from_min_size(
                egui::pos2(out.inner_rect.right() - 110.0, list_top + 6.0),
                Vec2::new(96.0, 22.0),
            );
            if ui
                .put(at, egui::Button::new(text))
                .on_hover_text("New flows arrived while you were scrolled away; jump to them")
                .clicked()
            {
                self.hist.to_live_end = true;
            }
        }
        if let Some((id, m)) = clicked {
            self.history_click(id, m);
        }
    }

    /// The message actions the flow detail's right-click menus offer, as
    /// the modules allow.
    pub(super) fn flow_message_actions(&self) -> Vec<MessageAction> {
        let mut out = vec![MessageAction::Replay, MessageAction::Fuzzer];
        if self.modules.has_action("active.scan_flows") {
            out.push(MessageAction::ActiveScan);
        }
        if self.modules.has_action("compare.send_to") {
            out.push(MessageAction::Comparer);
        }
        out.extend([
            MessageAction::Organizer,
            MessageAction::Note,
            MessageAction::Finding,
            MessageAction::CopyUrl,
            MessageAction::CopyCurl,
        ]);
        if self.modules.has_action("browser.open") {
            out.extend([
                MessageAction::BrowserRequest,
                MessageAction::BrowserResponse,
            ]);
        }
        out
    }

    /// Carry out a message action chosen in a flow's right-click menu.
    pub(super) fn flow_message_action(&mut self, f: &pb::Flow, a: MessageAction) {
        let id = f.id;
        match a {
            MessageAction::Replay => self.backend.create_replay(id),
            MessageAction::Fuzzer => self.fuzz_flow(id),
            MessageAction::ActiveScan => self.open_active_flow(id),
            MessageAction::Comparer => self.compare_from_flow(id),
            MessageAction::Organizer => self.organizer_save_form(organizer::SaveTarget::Flow(id)),
            MessageAction::Note => {
                let quote = self.flow_view.selected().map(<[u8]>::to_vec);
                self.add_to_note(vec![Ref::flow(id)], quote.as_deref());
            }
            MessageAction::Finding => {
                let shown = self.flow_view.selected().map(<[u8]>::to_vec);
                self.record_finding_form(id, shown.as_deref());
            }
            MessageAction::BrowserRequest | MessageAction::BrowserResponse => {
                self.open_flow_message(id, a)
            }
            MessageAction::CopyUrl => {
                if let Some(url) = auth::request_url(f) {
                    self.hist.copy = Some(url);
                }
            }
            MessageAction::CopyCurl => self.backend.flow_copy(
                vec![id],
                crate::client::CopyAs::Curl,
                self.hist.copy_credentials,
            ),
        }
    }

    fn flow_detail(&mut self, ui: &mut egui::Ui) {
        let Some(f) = self.detail.clone() else {
            ui.add_space(crate::panes::z(8.0));
            ui.label(
                RichText::new(if self.selected_flow.is_some() {
                    "Loading flow…"
                } else {
                    "Select a flow to see its request and response."
                })
                .weak(),
            );
            return;
        };
        // One line, cut at the pane's edge: a long URL must not widen the
        // pane (it pushed the response column off the screen).
        let title = flow_title(&f);
        ui.add(egui::Label::new(RichText::new(&title).strong().monospace()).truncate())
            .on_hover_text(title);
        ui.horizontal_wrapped(|ui| {
            let mut facts = vec![format!("{} · origin {}", f.http_version, f.origin)];
            if let Some(ip) = &f.ip {
                facts.push(format!("ip {ip}"));
            }
            if let Some(t) = &f.tls {
                facts.push(format!(
                    "TLS {} {} alpn {}",
                    t.version.as_deref().unwrap_or("?"),
                    t.sni
                        .as_deref()
                        .map(|s| format!("sni {s}"))
                        .unwrap_or_default(),
                    t.alpn.as_deref().unwrap_or("-")
                ));
            }
            if let Some(d) = f.duration_ms {
                facts.push(format!("{d} ms"));
            }
            ui.label(RichText::new(facts.join(" · ")).weak());
            if let Some(e) = &f.error {
                ui.label(RichText::new(format!("error: {e}")).color(RED));
            }
            for h in &f.hooks {
                ui.label(
                    RichText::new(format!(
                        "{} {} {}{}{}",
                        h.stage,
                        h.action,
                        h.direction,
                        h.actor
                            .as_deref()
                            .map(|a| format!(" by {a}"))
                            .unwrap_or_default(),
                        h.detail
                            .as_deref()
                            .map(|d| format!(" ({d})"))
                            .unwrap_or_default()
                    ))
                    .color(AMBER),
                );
            }
        });
        self.notes_line(ui, Ref::flow(f.id));
        if f.error
            .as_deref()
            .is_some_and(|e| e.starts_with("out of scope"))
        {
            let port = u16::try_from(f.port).unwrap_or(0);
            self.scope_actions(ui, &f.host, port);
        }

        if self.ext_flow_tabs(ui, f.id) {
            return;
        }
        let browser = self.render_browser();
        let actions = self.flow_message_actions();
        self.flow_view.set_actions(actions);
        let shown = self.flow_view.show(
            ui,
            &f,
            &mut self.config.message_layout,
            &mut self.config.inspector_hidden,
            render_view::RenderEnv {
                backend: &self.backend,
                browser: browser.as_deref(),
                daemon_is_local: self
                    .project
                    .as_ref()
                    .is_some_and(|e| e.local_project().is_some()),
                scripts: &mut self.config.render_scripts,
                resources: &mut self.config.render_resources,
                grpc: self.modules.shows("api"),
                location: if self.view == View::SiteMap {
                    "sitemap"
                } else {
                    "history"
                },
                panes_gen: self.panes_gen,
                offers: sent_by::Offers::of(&self.modules),
            },
        );
        if shown.settings_changed {
            self.save_config();
        }
        if let Some(a) = shown.action {
            self.flow_message_action(&f, a);
        }
        self.open_code(shown.code);
        if let Some(off) = shown.nav {
            self.flow_view.offset = off;
            self.backend
                .get_flow(f.id, off, VIEW_BYTES, FlowPurpose::Detail);
        }
    }

    /// The browser the Render tab draws pages with: the one given in the
    /// Project view, else the one found.
    pub(super) fn render_browser(&self) -> Option<PathBuf> {
        let given = self.browser_input.trim();
        if !given.is_empty() {
            return Some(PathBuf::from(given));
        }
        self.browser_found.as_ref().ok().map(|b| b.path.clone())
    }

    // ---- Intercept view -------------------------------------------------

    fn intercept_view(&mut self, ui: &mut egui::Ui) {
        // Burp's Proxy tab: the intercept queue, then the two rule tables.
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.proxy_pane, ProxyPane::Intercept, "Intercept");
            ui.selectable_value(
                &mut self.proxy_pane,
                ProxyPane::HttpRules,
                "HTTP match and replace",
            );
            ui.selectable_value(
                &mut self.proxy_pane,
                ProxyPane::WsRules,
                "WebSocket match and replace",
            );
            ui.selectable_value(&mut self.proxy_pane, ProxyPane::Settings, "Settings");
        });
        ui.separator();
        match self.proxy_pane {
            ProxyPane::Intercept => self.intercept_pane(ui),
            ProxyPane::HttpRules => self.rules_pane(ui),
            ProxyPane::WsRules => self.ws_rules_pane(ui),
            ProxyPane::Settings => self.proxy_settings_pane(ui),
        }
    }

    fn intercept_pane(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let on = self.queue.settings.enabled;
            if ui
                .add(
                    egui::Button::new(
                        RichText::new(if on {
                            "■ Intercept is ON"
                        } else {
                            "▶ Intercept is off"
                        })
                        .color(if on {
                            AMBER
                        } else {
                            ui.visuals().text_color()
                        }),
                    )
                    .selected(on),
                )
                .on_hover_text(self.keymap.tip("Turn intercept on or off", "intercept"))
                .clicked()
            {
                self.set_intercept(!on);
            }
            ui.label("Filter");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.icpt_filter_input)
                    .id_salt("intercept-filter")
                    .desired_width(crate::panes::z(320.0))
                    .font(crate::fonts::code(13.0))
                    .hint_text("flow query; empty holds everything"),
            );
            if self.focus_icpt_filter {
                r.request_focus();
                self.focus_icpt_filter = false;
            }
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            let resp_changed = ui
                .checkbox(&mut self.icpt_responses, "Hold responses")
                .changed();
            let ws_changed = ui
                .checkbox(&mut self.icpt_websockets, "Hold WebSockets")
                .on_hover_text("Hold WebSocket text and binary messages too: to the server, and to the client with Hold responses. The filter matches the connection's handshake. A held message stalls its direction, pings included.")
                .changed();
            if ui.button("Apply").clicked() || enter || resp_changed || ws_changed {
                self.set_intercept(on);
            }
            if ui
                .button("Rules…")
                .on_hover_text("Which requests and responses are held: the interception rules in Settings")
                .clicked()
            {
                self.proxy_pane = ProxyPane::Settings;
            }
            ui.separator();
            ui.label(format!("{} held", self.queue.items.len()));
            self.queue_buttons(ui);
        });
        ui.separator();
        crate::panes::Pane::left("held-queue")
            .resizable(true)
            .default_size(330.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                if self.queue.items.is_empty() {
                    ui.label(
                        RichText::new(if self.queue.settings.enabled {
                            "Nothing held. Matching requests will wait here."
                        } else {
                            "Intercept is off."
                        })
                        .weak(),
                    );
                }
                let keys = crate::nav::ListNav::begin(
                    ui,
                    self.queue.items.iter().map(|it| it.id),
                    self.held_selected,
                );
                let mut pick = keys.pick;
                if pick.is_some() {
                    // A key moves the selection alone, like a plain click.
                    self.quick.held_marked.clear();
                }
                let mut asked = None;
                egui::ScrollArea::vertical()
                    .auto_shrink(false)
                    .show(ui, |ui| {
                        for it in &self.queue.items {
                            let label = if it.websocket {
                                format!(
                                    "#{} ws {} {} {}:{}{}",
                                    it.id,
                                    if it.direction == "to_server" {
                                        "→"
                                    } else {
                                        "←"
                                    },
                                    it.method,
                                    it.host,
                                    it.port,
                                    path_and_query(&it.target).unwrap_or(&it.target)
                                )
                            } else if it.direction == "response" {
                                format!(
                                    "#{} ← {} {}:{}{}",
                                    it.id,
                                    it.status.map(|s| s.to_string()).unwrap_or_default(),
                                    it.host,
                                    it.port,
                                    path_and_query(&it.target).unwrap_or(&it.target)
                                )
                            } else {
                                format!(
                                    "#{} → {} {}:{}{}",
                                    it.id,
                                    it.method,
                                    it.host,
                                    it.port,
                                    path_and_query(&it.target).unwrap_or(&it.target)
                                )
                            };
                            let r = ui.selectable_label(
                                self.quick.is_marked(it.id, self.held_selected),
                                RichText::new(label).monospace(),
                            );
                            keys.row(it.id, &r);
                            if r.clicked() {
                                pick = Some(it.id);
                            }
                            if let Some(ask) = self.quick.held_menu(&r, it) {
                                asked = Some(ask);
                            }
                        }
                    });
                if let Some(id) = pick {
                    self.pick_held(ui, id);
                }
                if let Some(ask) = asked {
                    self.held_asked(ask);
                }
            });
        let Some(id) = self.held_selected else {
            ui.label(RichText::new("Select a held message.").weak());
            return;
        };
        ui.horizontal(|ui| match &self.held_item {
            Some(it) => {
                let title = format!(
                    "#{id} {} {} {}://{}:{}{} · {} · {} bytes",
                    it.direction,
                    it.method,
                    it.scheme,
                    it.host,
                    it.port,
                    path_and_query(&it.target).unwrap_or(&it.target),
                    it.http_version,
                    it.raw_len
                );
                // One line, whole on hover: a long URL would push the
                // Inspector off screen.
                ui.add(egui::Label::new(RichText::new(title).strong().monospace()).truncate());
            }
            None => {
                ui.label("Loading…");
            }
        });
        let mut toggled = false;
        // Wrapped: the row is wider than a small window.
        ui.horizontal_wrapped(|ui| {
            let ready = self.held_item.is_some();
            let modified = self.held_editor.is_modified();
            if ui
                .add_enabled(ready, egui::Button::new("Forward"))
                .on_hover_text(
                    self.keymap
                        .tip("Forward unchanged", "queue.forward-as-received"),
                )
                .clicked()
            {
                self.forward_selected(false);
            }
            if ui
                .add_enabled(
                    ready && modified,
                    egui::Button::new(RichText::new("Forward edited").strong()),
                )
                .on_hover_text(
                    self.keymap
                        .tip("Forward the bytes in the editor", "queue.forward"),
                )
                .clicked()
            {
                self.forward_selected(true);
            }
            if self.held_item.as_ref().is_some_and(gets_response)
                && ui
                    .button("Forward, hold response")
                    .on_hover_text(self.keymap.tip(
                        "Forward this request, with your edits if you made any, and hold the \
                         response to it, whatever the filter and the rules say",
                        "queue.forward-hold-response",
                    ))
                    .clicked()
            {
                self.forward_and_hold_response();
            }
            let websocket = self.held_item.as_ref().is_some_and(|i| i.websocket);
            if websocket {
                ui.label(RichText::new("edits go out as one uncompressed frame").weak());
            } else if self.held_decoded {
                ui.label(RichText::new("sent decoded, Content-Length set").weak());
            } else {
                ui.checkbox(&mut self.held_update_cl, "update Content-Length");
            }
            ui.separator();
            let was = self.held_decoded;
            ui.add_enabled_ui(ready && !modified && !websocket, |ui| {
                ui.toggle_value(&mut self.held_decoded, "Decoded")
                    .on_hover_text("Edit the body with chunked framing and content codings undone. Forward edited then sends it without Content-Encoding (and Transfer-Encoding), with Content-Length set. Undo your edits to switch.");
            });
            if was != self.held_decoded
                && let Some(it) = &self.held_item
            {
                self.held_editor
                    .set(held_bytes(it, self.held_decoded).to_vec());
            }
            if ui
                .add_enabled(ready, egui::Button::new(RichText::new("Drop").color(RED)))
                .on_hover_text(
                    self.keymap
                        .tip("It never reaches its destination", "queue.drop"),
                )
                .clicked()
            {
                self.drop_selected();
            }
            ui.separator();
            let is_request = self
                .held_item
                .as_ref()
                .is_some_and(|i| i.direction == "request");
            if ui
                .add_enabled(
                    ready && is_request && !self.held_decoded,
                    egui::Button::new("Send to Replay"),
                )
                .on_hover_text(self.keymap.tip("Create a Replay session from the bytes in the editor, your edits included. The held request stays held: forward or drop it as usual.", "queue.to-replay"))
                .on_disabled_hover_text("Only for held requests, and with Decoded off (the replay sends exactly these bytes)")
                .clicked()
            {
                self.held_to_replay();
            }
            if self.modules.shows("fuzzer")
                && ui
                    .add_enabled(
                        ready && is_request && !self.held_decoded,
                        egui::Button::new("Send to Intruder"),
                    )
                    .on_hover_text(self.keymap.tip(
                        "Load the bytes in the editor into Intruder. The held request stays held.",
                        "queue.to-intruder",
                    ))
                    .on_disabled_hover_text("Only for held requests, and with Decoded off")
                    .clicked()
            {
                self.held_to_intruder();
            }
            if modified {
                ui.label(RichText::new("edited: plain Forward discards the edits").color(AMBER));
            }
            ui.separator();
            toggled = inspector_toggle(ui, &mut self.config.inspector_hidden);
        });
        if toggled {
            self.save_config();
        }
        if self.held_grpc_for != self.held_selected {
            self.held_grpc = Default::default();
            self.held_grpc_for = self.held_selected;
        }
        let grpc_call = self
            .held_item
            .as_ref()
            .filter(|i| !i.websocket && self.modules.shows("api"))
            .map(|i| {
                let path =
                    path_and_query(&i.target).map(|p| p.split('?').next().unwrap_or(p).to_string());
                (i.direction == "request", path)
            });
        if let Some((request, path)) = grpc_call {
            ui.horizontal(|ui| {
                self.held_grpc.button(
                    ui,
                    &self.backend,
                    self.held_editor.bytes(),
                    request,
                    path.as_deref(),
                );
            });
            if let Some(new) = self.held_grpc.show(
                ui,
                &self.backend,
                self.held_editor.bytes(),
                request,
                path.as_deref(),
            ) {
                let n = self.held_editor.bytes().len();
                self.held_editor.replace(0..n, &new);
            }
        }
        if self
            .held_item
            .as_ref()
            .is_some_and(|i| i.http_version == "HTTP/2")
        {
            ui.label(RichText::new("HTTP/2: a rendered header block (`:method: GET` lines), a blank line, then the DATA payload.").weak());
        }
        if self.held_decoded
            && let Some(d) = self.held_item.as_ref().and_then(|i| i.decoding.as_ref())
        {
            ui.label(RichText::new(decoding_label(d)).color(if d.complete {
                ui.visuals().weak_text_color()
            } else {
                AMBER
            }));
        }
        let response = self
            .held_item
            .as_ref()
            .is_some_and(|i| i.direction == "response");
        let websocket = self.held_item.as_ref().is_some_and(|i| i.websocket);
        self.held_editor.pane = Some(if response {
            crate::theme::MessagePane::Response
        } else {
            crate::theme::MessagePane::Request
        });
        self.held_editor.method_change = self.held_item.is_some() && !response && !websocket;
        if !self.config.inspector_hidden && !websocket {
            let (req, resp) = if response {
                (None, Some(&mut self.held_editor))
            } else {
                (Some(&mut self.held_editor), None)
            };
            let plain = self.held_decoded;
            self.held_inspector
                .show(ui, "held-inspector", req, resp, plain);
        }
        if !websocket && let Some(item) = &self.held_item {
            self.held_panes.poll(ui.ctx(), &self.backend);
            let ident = msg_panes::hash_of((item.id, self.held_editor.generation()));
            let editor = &self.held_editor;
            let stand_in = || msg_panes::stand_in_request(&item.method, &item.target, &item.host);
            self.held_panes.for_bytes(
                ui.ctx(),
                ident,
                || {
                    if response {
                        (stand_in(), Some(editor.bytes().to_vec()))
                    } else {
                        (editor.bytes().to_vec(), None)
                    }
                },
                "intercept",
                self.panes_gen,
            );
            pane_tab_row(ui, &mut self.held_pane_tabs, &self.held_panes, response);
            if self.held_pane_tabs.show(ui, &self.held_panes, response) {
                return;
            }
        }
        self.ensure_payload_library();
        self.held_editor.set_payloads(self.payload_library.clone());
        self.held_editor.show(ui);
    }

    /// Ask the daemon for the payload library once per connection (the
    /// "Insert payload" menu's groups). Cheap on a reconnect: just a flag.
    fn ensure_payload_library(&mut self) {
        if !self.payload_library_asked {
            self.payload_library_asked = true;
            self.backend.payload_library();
        }
    }

    // ---- Match and replace rule panes ------------------------------------

    /// The shared rule table: one row per rule with an Enabled checkbox and
    /// the columns of the pane, then Add/Edit/Remove/Up/Down.
    fn rules_header(
        &mut self,
        ui: &mut egui::Ui,
        ws: bool,
        columns: &[&str],
        rows: Vec<Vec<String>>,
    ) {
        ui.label(
            RichText::new(if ws {
                "These rules replace parts of WebSocket messages passing through the proxy. \
                 A replaced message goes out as one uncompressed frame; after that the \
                 direction's compressed messages are sent decompressed. Rules do not apply \
                 to a message a person is holding in Intercept."
            } else {
                "These rules automatically replace parts of HTTP requests and responses \
                 passing through the proxy, in order. Type selects literal or regex \
                 (Rust regex syntax; $1 in the replacement)."
            })
            .weak(),
        );
        ui.add_space(crate::panes::z(4.0));
        // Header and rows share these widths (after the checkbox column).
        let check_w = crate::panes::z(30.0);
        let widths: &[f32] = if ws {
            &[110.0, 180.0, 260.0, 340.0, 70.0]
        } else {
            &[230.0, 180.0, 260.0, 340.0, 70.0]
        };
        let (head, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), row_h()), Sense::hover());
        let widths: Vec<f32> = widths.iter().map(|w| crate::panes::z(*w)).collect();
        let widths = &widths[..];
        let mut x = head.left() + check_w;
        for (c, w) in columns.iter().zip(widths) {
            let cell = Rect::from_min_size(egui::pos2(x, head.top()), Vec2::new(*w - 4.0, row_h()));
            ui.painter().with_clip_rect(cell).text(
                cell.left_center() + Vec2::new(4.0, 0.0),
                Align2::LEFT_CENTER,
                *c,
                crate::fonts::body(14.0),
                ui.visuals().strong_text_color(),
            );
            x += w;
        }
        ui.separator();
        let selected = if ws {
            self.ws_rule_selected
        } else {
            self.rule_selected
        };
        let mut toggled: Option<i64> = None;
        let mut picked: Option<i64> = None;
        egui::ScrollArea::vertical()
            .id_salt(if ws {
                "ws-rules-table"
            } else {
                "http-rules-table"
            })
            .auto_shrink(false)
            // Leave room for the button row below the table.
            .max_height((ui.available_height() - 44.0).max(120.0))
            .show(ui, |ui| {
                for (i, row) in rows.iter().enumerate() {
                    let (id, mut enabled) = if ws {
                        let r = &self.ws_rules[i];
                        (r.id, r.spec.as_ref().is_some_and(|s| s.enabled))
                    } else {
                        let r = &self.rules[i];
                        (r.id, r.spec.as_ref().is_some_and(|s| s.enabled))
                    };
                    let (rect, resp) = ui.allocate_exact_size(
                        Vec2::new(ui.available_width(), row_h() + 2.0),
                        Sense::click(),
                    );
                    if selected == Some(id) {
                        ui.painter()
                            .rect_filled(rect, 0.0, ui.visuals().selection.bg_fill);
                    } else if resp.hovered() {
                        ui.painter().rect_filled(
                            rect,
                            0.0,
                            ui.visuals().widgets.hovered.weak_bg_fill,
                        );
                    } else if i % 2 == 1 {
                        ui.painter()
                            .rect_filled(rect, 0.0, ui.visuals().faint_bg_color);
                    }
                    if resp.clicked() {
                        picked = Some(id);
                    }
                    let check = Rect::from_min_size(
                        rect.left_top() + Vec2::new(4.0, 1.0),
                        Vec2::new(check_w - 6.0, row_h()),
                    );
                    if ui
                        .put(check, egui::Checkbox::without_text(&mut enabled))
                        .changed()
                    {
                        toggled = Some(id);
                    }
                    let mut x = rect.left() + check_w;
                    let color = if enabled {
                        ui.visuals().text_color()
                    } else {
                        ui.visuals().weak_text_color()
                    };
                    for (cell, w) in row.iter().zip(widths) {
                        let r = Rect::from_min_size(
                            egui::pos2(x, rect.top()),
                            Vec2::new(*w - 4.0, rect.height()),
                        );
                        ui.painter().with_clip_rect(r).text(
                            r.left_center() + Vec2::new(4.0, 0.0),
                            Align2::LEFT_CENTER,
                            cell,
                            crate::fonts::code(13.0),
                            color,
                        );
                        x += w;
                    }
                    // Cells are clipped: the whole rule on hover.
                    resp.on_hover_text(
                        columns
                            .iter()
                            .zip(row)
                            .map(|(c, v)| format!("{c}: {v}"))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    );
                }
                if rows.is_empty() {
                    ui.label(RichText::new("No rules.").weak());
                }
            });
        ui.separator();
        let sel = if ws {
            self.ws_rule_selected
        } else {
            self.rule_selected
        };
        ui.horizontal(|ui| {
            let have = if ws {
                !self.ws_rules.is_empty()
            } else {
                !self.rules.is_empty()
            };
            if ui.button("Add").clicked() {
                self.rule_dialog = Some(rule_dialog::RuleDialog::new(ws));
            }
            if !ws {
                self.presets_menu(ui);
            }
            if ui
                .add_enabled(sel.is_some(), egui::Button::new("Edit"))
                .clicked()
                && let Some(id) = sel
            {
                self.rule_dialog = if ws {
                    self.ws_rules.iter().find(|r| r.id == id).and_then(|r| {
                        r.spec
                            .as_ref()
                            .map(|s| rule_dialog::RuleDialog::from_ws(id, s))
                    })
                } else {
                    self.rules.iter().find(|r| r.id == id).and_then(|r| {
                        r.spec
                            .as_ref()
                            .map(|s| rule_dialog::RuleDialog::from_http(id, s))
                    })
                };
            }
            if ui
                .add_enabled(
                    sel.is_some(),
                    egui::Button::new(RichText::new("Remove").color(RED)),
                )
                .clicked()
                && let Some(id) = sel
            {
                if ws {
                    self.backend.delete_ws_rule(id);
                } else {
                    self.backend.delete_rule(id);
                }
            }
            if ui
                .add_enabled(sel.is_some() && have, egui::Button::new("Up"))
                .clicked()
                && let Some(id) = sel
            {
                if ws {
                    self.backend.move_ws_rule(id, true);
                } else {
                    self.backend.move_rule(id, true);
                }
            }
            if ui
                .add_enabled(sel.is_some() && have, egui::Button::new("Down"))
                .clicked()
                && let Some(id) = sel
            {
                if ws {
                    self.backend.move_ws_rule(id, false);
                } else {
                    self.backend.move_rule(id, false);
                }
            }
        });
        if let Some(id) = sel {
            let summary = if ws {
                self.ws_rules
                    .iter()
                    .find(|r| r.id == id)
                    .and_then(|r| r.spec.clone())
                    .map(|s| s.direction)
            } else {
                self.rules
                    .iter()
                    .find(|r| r.id == id)
                    .and_then(|r| r.spec.clone())
                    .map(|s| rule_dialog::summary(&s))
            };
            if let Some(item) = summary {
                ui.separator();
                ui.label(RichText::new(item).weak());
            }
        }
        if let Some(id) = toggled {
            if ws {
                if let Some(rule) = self.ws_rules.iter().find(|r| r.id == id)
                    && let Some(mut s) = rule.spec.clone()
                {
                    s.enabled = !s.enabled;
                    self.backend.update_ws_rule(id, s);
                }
            } else if let Some(rule) = self.rules.iter().find(|r| r.id == id)
                && let Some(mut s) = rule.spec.clone()
            {
                s.enabled = !s.enabled;
                self.backend.update_rule(id, s);
            }
        }
        if let Some(id) = picked {
            if ws {
                self.ws_rule_selected = Some(id);
            } else {
                self.rule_selected = Some(id);
            }
        }
    }

    /// "Add preset ▾": a starter rule opens in the rule dialog, filled in and
    /// switched off, to be checked and saved like any new rule.
    fn presets_menu(&mut self, ui: &mut egui::Ui) {
        if self.rule_presets.is_none() {
            // Asked once; a failure shows in the log and leaves the menu empty.
            self.rule_presets = Some(Vec::new());
            self.backend.rule_presets();
        }
        let presets = self.rule_presets.clone().unwrap_or_default();
        ui.menu_button("Add preset ▾", |ui| {
            if presets.is_empty() {
                ui.label(RichText::new("No presets from the daemon.").weak());
            }
            for p in &presets {
                if ui.button(&p.title).on_hover_text(&p.description).clicked()
                    && let Some(spec) = &p.rule
                {
                    self.rule_dialog = Some(rule_dialog::RuleDialog::from_preset(spec));
                    ui.close();
                }
            }
        });
    }

    fn rules_pane(&mut self, ui: &mut egui::Ui) {
        let rows: Vec<Vec<String>> = self
            .rules
            .iter()
            .map(|r| {
                let s = r.spec.clone().unwrap_or_default();
                let item = match (&s.part, &s.header_name) {
                    (p, Some(h)) if p == "header" => format!("{} {}: {}", s.direction, p, h),
                    (p, _) => format!("{}/{}", s.direction, p),
                };
                vec![
                    item,
                    s.name.clone(),
                    s.pattern.clone(),
                    rule_dialog::replace_text(&s),
                    if s.regex { "Regex" } else { "Literal" }.into(),
                ]
            })
            .collect();
        self.rules_header(
            ui,
            false,
            &["Item", "Name", "Match", "Replace", "Type"],
            rows,
        );
    }

    fn ws_rules_pane(&mut self, ui: &mut egui::Ui) {
        let rows: Vec<Vec<String>> = self
            .ws_rules
            .iter()
            .map(|r| {
                let s = r.spec.clone().unwrap_or_default();
                vec![
                    s.direction.clone(),
                    s.name.clone(),
                    s.pattern.clone(),
                    s.replacement.clone(),
                    if s.regex { "Regex" } else { "Literal" }.into(),
                ]
            })
            .collect();
        self.rules_header(
            ui,
            true,
            &["Direction", "Name", "Match", "Replace", "Type"],
            rows,
        );
    }

    // ---- Replay view ----------------------------------------------------

    fn replay_view(&mut self, ui: &mut egui::Ui) {
        crate::panes::Pane::left("replay-sessions")
            .resizable(true)
            .default_size(300.0)
            .show(ui, |ui| {
                ui.set_min_size(ui.available_size());
                ui.horizontal_wrapped(|ui| {
                    ui.strong("Sessions");
                    let from = self.selected_flow;
                    if ui
                        .add_enabled(
                            from.is_some(),
                            egui::Button::new(match from {
                                Some(id) => format!("New from flow #{id}"),
                                None => "New from selected flow".into(),
                            }),
                        )
                        .on_hover_text(
                            self.keymap
                                .tip("Select a flow in History first", "flow.replay"),
                        )
                        .clicked()
                        && let Some(id) = from
                    {
                        self.backend.create_replay(id);
                    }
                    if ui
                        .button("Paste URL or curl")
                        .on_hover_text(self.keymap.tip(
                            "A new session from what is on the clipboard: a URL, a curl command \
                             (as a browser's developer tools copy it) or a whole request. \
                             Nothing is sent.",
                            "replay.paste",
                        ))
                        .clicked()
                    {
                        self.replay_paste();
                    }
                    let n = if self.replay_marked.is_empty() {
                        usize::from(self.replay_selected.is_some())
                    } else {
                        self.replay_marked.len()
                    };
                    if ui
                        .add_enabled(
                            n > 0,
                            egui::Button::new(if n > 1 {
                                format!("Delete ({n})")
                            } else {
                                "Delete".into()
                            }),
                        )
                        .on_hover_text(self.keymap.tip(
                            "Delete the marked sessions. Ctrl+click marks more, Shift+click a \
                             range; right-click a session for its menu.",
                            "replay.delete",
                        ))
                        .clicked()
                    {
                        self.replay_ask_delete();
                    }
                    self.replay_closed_menu(ui);
                });
                let (toggle, range) = ui.input(|i| (i.modifiers.command, i.modifiers.shift));
                let sessions = std::mem::take(&mut self.sessions);
                let groups = crate::notebook::grouped(&sessions, |s| s.collection.as_str());
                let order: Vec<i64> = groups
                    .iter()
                    .filter(|(c, _)| !self.notes.folded_collections.contains(*c))
                    .flat_map(|(_, v)| v.iter().map(|s| s.id))
                    .collect();
                let collections: Vec<String> = groups
                    .iter()
                    .filter(|(c, _)| !c.is_empty())
                    .map(|(c, _)| c.to_string())
                    .collect();
                let mut list = ui.available_rect_before_wrap();
                // As tall as it was drawn last, so that a short list leaves the
                // keys to the sends below it.
                let drawn = egui::Id::unique("replay-sessions-drawn");
                let most = ui.available_height() * 0.45;
                let last = ui.data(|d| d.get_temp::<f32>(drawn));
                list.set_height(last.map_or(most, |h| h.min(most)));
                let keys = crate::nav::ListNav::begin_in(
                    ui,
                    list,
                    order.iter().copied(),
                    self.replay_selected,
                );
                let mut pick = keys.pick;
                if pick.is_some() {
                    // A key moves the selection alone, like a plain click.
                    self.replay_marked.clear();
                }
                egui::ScrollArea::vertical()
                    .id_salt("sessions")
                    .max_height(most)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if sessions.is_empty() {
                            ui.label(RichText::new("No sessions yet.").weak());
                        }
                        for (name, in_it) in &groups {
                            let open = !self.notes.folded_collections.contains(*name);
                            let mut draw = |ui: &mut egui::Ui| {
                                for s in in_it {
                                    let r = self.replay_row(ui, s, &collections);
                                    keys.row(s.id, &r);
                                    if r.clicked() {
                                        pick = Some(s.id);
                                    }
                                }
                            };
                            if name.is_empty() {
                                draw(ui);
                                continue;
                            }
                            let h = notes::folder_header(name, in_it.len(), open);
                            let h = h.show(ui, draw).header_response;
                            if h.clicked() {
                                notes::toggle(&mut self.notes.folded_collections, name);
                            }
                            self.replay_collection_header(&h, name, in_it);
                        }
                    });
                let end = ui.cursor().top();
                ui.data_mut(|d| d.insert_temp(drawn, end - list.top()));
                drop(groups);
                self.sessions = sessions;
                if let Some(id) = pick {
                    let anchor = self.replay_selected;
                    if self.replay_marked.is_empty() {
                        self.replay_marked.extend(anchor);
                    }
                    mark_rows(&mut self.replay_marked, &order, anchor, id, toggle, range);
                    // Ctrl-clicking the open session off keeps it open.
                    if !(toggle && !self.replay_marked.contains(&id)) {
                        self.select_session(id);
                    }
                }
                ui.separator();
                self.replay_sends_ui(ui);
            });
        let Some(r) = self.replay.clone() else {
            ui.label(
                RichText::new(if self.replay_selected.is_some() {
                    "Loading…"
                } else {
                    "Select a session, or create one from a flow in History."
                })
                .weak(),
            );
            return;
        };
        let s = r.session.clone().unwrap_or_default();
        let t = s.target.clone().unwrap_or_default();
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "{} · {}://{}:{} {}{}",
                    s.name,
                    t.scheme,
                    t.host,
                    t.port,
                    t.http_version,
                    t.sni
                        .as_deref()
                        .map(|x| format!(" · sni {x}"))
                        .unwrap_or_default()
                ))
                .strong()
                .monospace(),
            );
            if let Some(src) = s.source_flow_id {
                ui.label(RichText::new(format!("from flow #{src}")).weak());
            }
        });
        self.session_note_field(ui, &s);
        self.notes_line(ui, Ref::replay(s.id));
        let past = self.replay_sends.flow();
        ui.horizontal(|ui| {
            let label = if self.replay_sending {
                "Sending…"
            } else {
                "Send"
            };
            if ui
                .add_enabled(
                    !self.replay_sending && past.is_none(),
                    egui::Button::new(RichText::new(label).strong()),
                )
                .on_disabled_hover_text(if past.is_some() {
                    "This is a past send. Go back to the draft, or edit a copy of this request, to send."
                } else {
                    "Waiting for the response"
                })
                .on_hover_text(self.keymap.tip(
                    "Saves edits first, then sends the bytes as shown, with the session's options (⚙ Options).",
                    "replay.send",
                ))
                .clicked()
            {
                self.send_replay();
            }
            self.replay_options_menu(ui, &s);
            let names = self.profiles.names();
            ui.label("session")
                .on_hover_text("Send with a session profile: its macros run first, its cookie jar and variables go into the request (Sessions view)");
            sessions::picker(ui, "replay-session-profile", &mut self.replay_profile, &names);
            if self.modules.shows("transform") {
                ui.checkbox(&mut self.replay_transform, "expand tags")
                    .on_hover_text("Expand transform tags (<@base64>..</@base64> and the rest, Tags ▾) when sending; the tagged request is kept as the flow's original");
            }
            ui.label("timeout");
            ui.add(
                egui::DragValue::new(&mut self.replay_timeout_s)
                    .range(1..=600)
                    .suffix(" s"),
            );
            if ui
                .add_enabled(
                    past.is_none() && self.replay_editor.is_modified(),
                    egui::Button::new("Save"),
                )
                .on_hover_text(self.keymap.tip("Save the edits", "replay.save"))
                .clicked()
            {
                self.replay_snapshot();
                self.backend
                    .save_replay(s.id, self.replay_editor.bytes().to_vec());
            }
            if ui
                .button("Send to Intruder")
                .on_hover_text(
                    self.keymap
                        .tip("Load the request shown into Intruder", "replay.to-intruder"),
                )
                .clicked()
            {
                self.replay_to_intruder();
            }
            self.replay_browser_menu(ui, s.id);
            if ui
                .button("Delete session")
                .on_hover_text("Delete this session (asks first; its sends stay in History)")
                .clicked()
            {
                self.replay_confirm_delete = Some(vec![s.id]);
            }
            ui.separator();
            let before = self.config.replay_columns;
            ui.selectable_value(&mut self.config.replay_columns, false, "Rows")
                .on_hover_text("Request above, response below");
            ui.selectable_value(&mut self.config.replay_columns, true, "Columns")
                .on_hover_text("Request left, response right");
            if self.config.replay_columns != before {
                self.save_config();
            }
            ui.separator();
            if inspector_toggle(ui, &mut self.config.inspector_hidden) {
                self.save_config();
            }
        });
        if !self.config.inspector_hidden {
            let response = (self.replay_tab == ReplayTab::Response
                && self.response_shown.is_some())
            .then_some(&mut self.response_view);
            let request = match past {
                Some(_) => &mut self.replay_sends.view,
                None => &mut self.replay_editor,
            };
            let before =
                self.replay_inspector
                    .show(ui, "replay-inspector", Some(request), response, false);
            if let Some(before) = before {
                // ◀ Back returns to the request as it was.
                self.replay_versions.snapshot(&before);
                self.replay_versions.snapshot(self.replay_editor.bytes());
            }
        }
        if self.config.replay_columns {
            // Request left, response right, split by a handle the person
            // drags.
            let w = ui.available_width();
            crate::panes::Pane::right("replay-response-column")
                .resizable(true)
                .default_size(w * 0.5)
                .min_size(200.0)
                .show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    self.replay_response_ui(ui);
                });
            crate::panes::rest(ui, "replay-response-column", false, |ui| {
                flow_view::beside_pane(ui).show(ui, |ui| self.replay_request_ui(ui));
            });
        } else {
            let h = ui.available_height();
            crate::panes::Pane::bottom("replay-bottom")
                .resizable(true)
                .default_size((h * 0.5).max(300.0))
                .min_size(120.0)
                .show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    self.replay_response_ui(ui);
                });
            crate::panes::rest(ui, "replay-bottom", true, |ui| self.replay_request_ui(ui));
        }
    }

    /// A session in Replay's list.
    fn replay_row(
        &mut self,
        ui: &mut egui::Ui,
        s: &pb::ReplaySession,
        collections: &[String],
    ) -> egui::Response {
        let t = s.target.clone().unwrap_or_default();
        let label = format!(
            "{}  {}://{}:{} · {} sends",
            s.name, t.scheme, t.host, t.port, s.send_count
        );
        let marked = self.replay_marked.contains(&s.id)
            || (self.replay_marked.is_empty() && Some(s.id) == self.replay_selected);
        let mut row = ui
            .selectable_label(marked, RichText::new(label).monospace())
            .interact(egui::Sense::click_and_drag());
        if !s.note.is_empty() {
            row = row.on_hover_text(&s.note);
        }
        let ids = self.sessions_meant(s.id);
        row.dnd_set_drag_payload(ids.clone());
        row.context_menu(|ui| {
            let now = (ids.len() == 1).then_some(s.collection.as_str());
            self.replay_move_menu(ui, collections, &ids, now);
            if ui
                .button("Add to note…")
                .on_hover_text("Write about it in a note, with a link back to it")
                .clicked()
            {
                self.add_to_note(ids.iter().copied().map(Ref::replay).collect(), None);
                ui.close();
            }
            ui.separator();
            let text = if ids.len() > 1 {
                format!("Delete {} marked sessions…", ids.len())
            } else {
                format!("Delete {}…", s.name)
            };
            if ui.button(RichText::new(text).color(RED)).clicked() {
                self.replay_confirm_delete = Some(ids.clone());
                ui.close();
            }
        });
        row
    }

    /// What a collection's header in Replay's list takes: sessions dropped
    /// on it, and its menu.
    fn replay_collection_header(
        &mut self,
        h: &egui::Response,
        name: &str,
        sessions: &[&pb::ReplaySession],
    ) {
        if h.dnd_hover_payload::<Vec<i64>>().is_some() {
            let stroke = h.ctx.global_style().visuals.selection.stroke;
            h.ctx.layer_painter(h.layer_id).rect_stroke(
                h.rect,
                2.0,
                stroke,
                egui::StrokeKind::Inside,
            );
        }
        if let Some(ids) = h.dnd_release_payload::<Vec<i64>>() {
            self.replay_move(&ids, None, name);
        }
        h.context_menu(|ui| {
            if ui.button("Rename…").clicked() {
                self.collect_form(Vec::new(), Some(name.to_string()));
                ui.close();
            }
            if ui
                .button("Ungroup")
                .on_hover_text("Keep the sessions, in no collection")
                .clicked()
            {
                self.replay_move(&[], Some(name), "");
                ui.close();
            }
            ui.separator();
            let delete = format!("Delete its {} sessions…", sessions.len());
            if ui.button(RichText::new(delete).color(RED)).clicked() {
                self.replay_confirm_delete = Some(sessions.iter().map(|s| s.id).collect());
                ui.close();
            }
        });
    }

    /// Replay's response side: the response of the send shown, or the diff.
    fn replay_response_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.replay_tab, ReplayTab::Response, "Response");
            ui.selectable_value(&mut self.replay_tab, ReplayTab::Diff, "Diff");
        });
        match self.replay_tab {
            ReplayTab::Response => {
                if self.response_shown.is_none() {
                    ui.label(RichText::new("Send the request, or pick a send on the left.").weak());
                } else {
                    ui.label(RichText::new(&self.response_title).monospace());
                    if let Some(n) = &self.replay_note {
                        ui.label(RichText::new(n).weak());
                    }
                    self.replay_panes_update(ui.ctx());
                    pane_tab_row(ui, &mut self.replay_resp_tabs, &self.replay_panes, true);
                    if !self.replay_resp_tabs.show(ui, &self.replay_panes, true) {
                        self.replay_reflections_ui(ui);
                        self.response_view.show(ui);
                    }
                }
            }
            ReplayTab::Diff => self.diff_pane(ui),
        }
    }

    /// The request on view: the past send's, or the draft.
    fn replay_request_shown(&self) -> &ByteEditor {
        match self.replay_sends.flow() {
            Some(_) => &self.replay_sends.view,
            None => &self.replay_editor,
        }
    }

    /// Replay's request side: versions, edit history and the editor, or the
    /// past send picked in the list.
    fn replay_request_ui(&mut self, ui: &mut egui::Ui) {
        if self.replay_sends.flow().is_some() {
            return self.replay_sent_ui(ui);
        }
        ui.label(
            RichText::new("Draft (sent as written, with the session's options; HTTP/2 targets: a rendered header block)")
                .weak(),
        );
        // Request versions (Repeater-style tabs) and the edit history.
        let modified = self.replay_editor.is_modified();
        match self.replay_versions.show(ui, modified, "replay") {
            crate::versions::Act::None => {}
            crate::versions::Act::Switch(k) => self.replay_switch_version(k),
            crate::versions::Act::New => self.replay_new_version(),
            crate::versions::Act::Delete(k) => self.replay_delete_version(k),
            crate::versions::Act::Back => self.replay_navigate(true),
            crate::versions::Act::Forward => self.replay_navigate(false),
            crate::versions::Act::Snapshot => self.replay_snapshot(),
        }
        if self.replay_grpc_for != self.replay_selected {
            self.replay_grpc = Default::default();
            self.replay_grpc_for = self.replay_selected;
        }
        if self.modules.shows("api") {
            ui.horizontal(|ui| {
                self.replay_grpc
                    .button(ui, &self.backend, self.replay_editor.bytes(), true, None);
            });
            if let Some(new) =
                self.replay_grpc
                    .show(ui, &self.backend, self.replay_editor.bytes(), true, None)
            {
                let n = self.replay_editor.bytes().len();
                self.replay_editor.replace(0..n, &new);
            }
        }
        self.replay_panes_update(ui.ctx());
        pane_tab_row(ui, &mut self.replay_req_tabs, &self.replay_panes, false);
        if !self.replay_req_tabs.show(ui, &self.replay_panes, false) {
            self.ensure_payload_library();
            self.replay_editor
                .set_payloads(self.payload_library.clone());
            self.replay_editor.show(ui);
        }
    }

    /// Run Replay's message panes on the request and the response shown
    /// (again once they change).
    fn replay_panes_update(&mut self, ctx: &egui::Context) {
        self.replay_panes.poll(ctx, &self.backend);
        let with_response = self.response_shown.is_some();
        let ident = msg_panes::hash_of((
            self.replay_selected,
            self.replay_sends.flow(),
            self.replay_request_shown().generation(),
            with_response.then(|| self.response_view.generation()),
        ));
        let (req, resp) = (
            match self.replay_sends.flow() {
                Some(_) => &self.replay_sends.view,
                None => &self.replay_editor,
            },
            &self.response_view,
        );
        self.replay_panes.for_bytes(
            ctx,
            ident,
            || {
                (
                    req.bytes().to_vec(),
                    with_response.then(|| resp.bytes().to_vec()),
                )
            },
            "replay",
            self.panes_gen,
        );
    }

    fn diff_pane(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Flow A");
            ui.add(egui::TextEdit::singleline(&mut self.diff_a).desired_width(crate::panes::z(70.0)));
            ui.label("Flow B");
            ui.add(egui::TextEdit::singleline(&mut self.diff_b).desired_width(crate::panes::z(70.0)));
            ui.selectable_value(&mut self.diff_request, false, "Responses");
            ui.selectable_value(&mut self.diff_request, true, "Requests");
            ui.checkbox(&mut self.diff_raw, "Raw bytes")
                .on_hover_text("Compare bodies as captured. By default chunked framing and content codings (gzip, br, ...) are undone first.");
            let (a, b) = (
                self.diff_a.trim().parse::<i64>(),
                self.diff_b.trim().parse::<i64>(),
            );
            if ui
                .add_enabled(a.is_ok() && b.is_ok(), egui::Button::new("Diff"))
                .clicked()
                && let (Ok(a), Ok(b)) = (a, b)
            {
                self.backend
                    .diff_with(a, b, self.diff_request, self.diff_raw);
            }
            ui.label(RichText::new("pick sends with A/B, or flows in History").weak());
        });
        if self.diff_rows.is_empty() {
            return;
        }
        ui.label(RichText::new(&self.diff_title).strong());
        diff_rows_ui(ui, &self.diff_rows);
    }
}

/// The **Inspector** switch of Intercept and Replay (shared with the flow
/// detail's). Returns true when it was flipped.
fn inspector_toggle(ui: &mut egui::Ui, hidden: &mut bool) -> bool {
    let mut shown = !*hidden;
    let r = ui.toggle_value(&mut shown, "Inspector").on_hover_text(
        "The message's values in one list (query and body parameters, cookies, headers) \
         and the selection decoded",
    );
    *hidden = !shown;
    r.changed()
}

fn scope_layer(
    ui: &mut egui::Ui,
    name: &str,
    state: Option<&str>,
    error: &str,
    scope: Option<&pb::Scope>,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(format!("{name}:")).strong());
        if let Some(st) = state {
            ui.label(st);
        }
        if !error.is_empty() {
            ui.label(RichText::new(error).color(RED));
        }
        match scope {
            None => {
                ui.label(
                    RichText::new(if name == "Working" {
                        "not set (no narrowing)"
                    } else {
                        "none"
                    })
                    .weak(),
                );
            }
            Some(s) => {
                for (kind, rules, color) in [("allow", &s.allow, GREEN), ("deny", &s.deny, RED)] {
                    for r in rules {
                        ui.label(
                            RichText::new(format!("{kind} {}", rule_text(r)))
                                .monospace()
                                .color(color),
                        );
                    }
                }
                if s.allow.is_empty() && s.deny.is_empty() {
                    ui.label(RichText::new("empty").weak());
                }
            }
        }
    });
}

fn rule_text(r: &pb::Rule) -> String {
    let mut parts = Vec::new();
    if let Some(h) = &r.host {
        parts.push(h.clone());
    }
    if let Some(c) = &r.cidr {
        parts.push(c.clone());
    }
    if !r.ports.is_empty() {
        parts.push(format!("ports {}", r.ports.join(",")));
    }
    if let Some(p) = &r.path {
        parts.push(format!("path {p}"));
    }
    if parts.is_empty() {
        "*".into()
    } else {
        parts.join(" ")
    }
}

/// A JSON body, indented two spaces per level; `None` when the bytes are
/// not JSON. Only white space changes: keys keep their order and numbers
/// and strings their exact text.
fn pretty_json(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    serde_json::from_str::<serde::de::IgnoredAny>(trimmed).ok()?;
    let mut out = String::with_capacity(trimmed.len() * 2);
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        out.extend(std::iter::repeat_n("  ", depth));
    };
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '{' | '[' => {
                while chars.next_if(|n| n.is_whitespace()).is_some() {}
                let close = if c == '{' { '}' } else { ']' };
                out.push(c);
                if chars.next_if_eq(&close).is_some() {
                    out.push(close);
                } else {
                    depth += 1;
                    newline(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    Some(out)
}

/// Readable text of an HTML body: script and style blocks dropped, tags
/// turned into line breaks, entities decoded. A preview, not a browser.
fn html_text(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    // Drop script and style blocks first, case-insensitively.
    let mut work = raw.into_owned();
    for tag in ["script", "style"] {
        while let Some(i) = work.to_ascii_lowercase().find(&format!("<{tag}")) {
            let Some(close_rel) = work[i..].to_ascii_lowercase().find(&format!("</{tag}")) else {
                break;
            };
            let after = i + close_rel;
            let end = work[after..]
                .find('>')
                .map(|e| after + e + 1)
                .unwrap_or(work.len());
            work.replace_range(i..end, "");
        }
    }
    // Strip the remaining tags; a tag end becomes a line break, which keeps
    // paragraphs, headings and list items readable.
    let mut text = String::new();
    let mut tag = false;
    for c in work.chars() {
        match c {
            '<' => tag = true,
            '>' => {
                tag = false;
                if !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            c if !tag => text.push(c),
            _ => {}
        }
    }
    // Collapse blank lines and decode a few entities.
    let mut out = String::new();
    let mut blank = false;
    for line in text.lines() {
        let line = line
            .trim()
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'");
        if line.is_empty() {
            blank = !out.is_empty();
            continue;
        }
        if blank && !out.is_empty() {
            out.push('\n');
        }
        blank = false;
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Rendered HTML preview of a response body.
fn render_html(ui: &mut egui::Ui, body: &[u8]) {
    egui::ScrollArea::vertical()
        .id_salt("render-view")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(html_text(body)).monospace());
        });
}

/// A response as Replay shows it: with `unpack`, the decoded body in place
/// of the raw one when decoding undid something.
fn response_bytes(m: pb::FlowMessage, unpack: bool) -> Vec<u8> {
    let undone = m.decoding.as_ref().is_some_and(|d| !d.undone.is_empty());
    if unpack && undone {
        message_bytes(&crate::state::decoded_message(m))
    } else {
        message_bytes(&m)
    }
}

fn message_bytes(m: &pb::FlowMessage) -> Vec<u8> {
    let mut b = m.head.as_ref().map(|p| p.data.clone()).unwrap_or_default();
    if let Some(p) = &m.body {
        b.extend_from_slice(&p.data);
    }
    b
}

fn flow_title(f: &pb::Flow) -> String {
    format!(
        "#{} {} {}://{}:{}{} → {}",
        f.id,
        f.method,
        f.scheme,
        f.host,
        f.port,
        path_and_query(&f.target).unwrap_or(&f.target),
        match (f.status, &f.error) {
            (Some(s), _) => s.to_string(),
            (None, Some(_)) => "error".into(),
            _ => "no response".into(),
        }
    )
}

fn summary_title(f: &pb::FlowSummary) -> String {
    format!(
        "#{} {} {}://{}:{}{} → {}{}",
        f.id,
        f.method,
        f.scheme,
        f.host,
        f.port,
        path_and_query(&f.target).unwrap_or(&f.target),
        match (f.status, &f.error) {
            (Some(s), _) => s.to_string(),
            (None, Some(e)) => format!("error: {e}"),
            _ => "no response".into(),
        },
        f.duration_ms
            .map(|d| format!(" · {d} ms"))
            .unwrap_or_default()
    )
}

/// The side-by-side diff, as in the prototype: changed lines tinted, the
/// changed characters inside them highlighted.
fn diff_rows_ui(ui: &mut egui::Ui, rows: &[DiffRow]) {
    let font = crate::fonts::code(12.5);
    let half = (ui.available_width() - 16.0) / 2.0;
    let visuals = ui.visuals().clone();
    let line = |text: &str, hl: &Option<std::ops::Range<usize>>| {
        let mut job = egui::text::LayoutJob::default();
        let base = egui::TextFormat {
            font_id: font.clone(),
            color: visuals.text_color(),
            ..Default::default()
        };
        let strong = egui::TextFormat {
            background: Color32::from_rgba_unmultiplied(255, 200, 0, 90),
            ..base.clone()
        };
        let chars: Vec<char> = text.chars().collect();
        let r = hl.clone().unwrap_or(0..0);
        let r = r.start.min(chars.len())..r.end.min(chars.len());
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
    let rows_keep = crate::panes::rows(ui, "pairs", row_h());
    let rows_out = rows_keep
        .area(
            egui::ScrollArea::vertical()
                .id_salt("diff")
                .auto_shrink(false),
        )
        .show_rows(ui, row_h(), rows.len(), |ui, range| {
            for row in &rows[range] {
                if row.kind == Kind::Header {
                    fixed_row(ui, row_h(), |ui| {
                        ui.label(
                            RichText::new(row.left.as_deref().unwrap_or(""))
                                .monospace()
                                .color(BLUE),
                        )
                    });
                    continue;
                }
                let (lbg, rbg) = match row.kind {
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
                    _ => (Color32::TRANSPARENT, Color32::TRANSPARENT),
                };
                ui.horizontal(|ui| {
                    for (text, hl, bg) in [
                        (&row.left, &row.left_hl, lbg),
                        (&row.right, &row.right_hl, rbg),
                    ] {
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::new(half, row_h()), Sense::hover());
                        ui.painter().rect_filled(rect, 0.0, bg);
                        if let Some(t) = text {
                            let galley = ui.fonts_mut(|f| f.layout_job(line(t, hl)));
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
    rows_keep.shown(ui, rows_out.state.clamped_offset().y);
}

impl eframe::App for App {
    /// Mouse wheel steps scroll at once, not eased over several frames.
    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        let line = ctx.options(|o| o.input_options.line_scroll_speed);
        crate::panes::instant_wheel(raw_input, line);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.sync_title_bar(&ctx, ui.visuals());
        self.sync_title(&ctx);
        while let Ok(m) = self.backend.rx.try_recv() {
            self.handle(m);
        }
        // Navigation keys scroll the pane under the pointer, unless it holds
        // a keyboard list (the shortcuts below move those).
        self.places.visit(self.place());
        self.run_shortcuts(&ctx);
        self.lock_tick(&ctx);
        if !self.palette.is_open() {
            crate::nav::scroll_hovered(&ctx);
            self.list_keys(&ctx);
            self.mouse_nav(&ctx);
        }
        // History and the Site map share one flow list, each with its own
        // query: load the new view's query when moving between them.
        self.sync_flow_list_view();
        self.findings_tick(&ctx);
        self.sitemap_tick(&ctx);
        self.sessions_tick();
        self.ws_tick(&ctx);
        self.imports_tick(&ctx);
        self.crawl_tick(&ctx);
        self.discover_tick(&ctx);
        self.sequencer_tick(&ctx);
        self.collab_tick(&ctx);
        self.logger_tick(&ctx);
        self.organizer_tick(&ctx);
        self.workflows_tick();
        self.search_tick(&ctx);
        self.notes_tick(&ctx);
        self.page_state_tick();
        self.pauses_tick(&ctx);
        self.market_news();
        self.together_tick();
        self.menus(ui);
        self.together_strip(ui);
        let zone = view_id(self.view).unwrap_or("view");
        egui::CentralPanel::default()
            .show(ui, |ui| crate::panes::zone(ui, zone, |ui| self.view_ui(ui)));
        self.after_views(&ctx);
        self.places.visit(self.place());
        self.count_opened();
    }
}

impl App {
    /// Name the project in the window's title, so that windows on different
    /// projects are told apart.
    fn sync_title(&mut self, ctx: &egui::Context) {
        let title = window_title(self.project.as_ref().map(project_shown).as_deref());
        if title != self.title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.title = title;
        }
    }

    /// What to do when another project's server runs: go there, or stop it.
    fn other_server_ui(&mut self, ui: &mut egui::Ui) {
        let Some((other, asked)) = self.other_server.clone() else {
            return;
        };
        let path = oxytalon_api::host::shown(&other);
        ui.label(format!(
            "One OxyTalon server runs on a computer at a time, and it is the one of {path}."
        ));
        ui.horizontal_wrapped(|ui| {
            if ui.button(format!("Open {path}")).clicked() {
                self.open_project(other.clone());
                return;
            }
            let Some(next) = self.project.clone() else {
                return;
            };
            let text = if asked {
                RichText::new("Its jobs end and agents that use it lose it. Stop it").color(RED)
            } else {
                RichText::new("Stop that server and open this project")
            };
            if ui.button(text).clicked() {
                if asked {
                    self.other_server = None;
                    self.backend.stop_other(other, next);
                } else {
                    self.other_server = Some((other, true));
                }
            }
        });
    }

    /// Colour the native title bar like the top bar (Windows only; elsewhere
    /// the window manager draws it): when the theme's colours change, and a
    /// few times more after that (`TitleBarSync`), because at start-up the
    /// window is shown and set up after the first frames and a colour given
    /// too early did not stay.
    fn sync_title_bar(&mut self, ctx: &egui::Context, visuals: &egui::Visuals) {
        let colors = crate::theme::title_bar_colors(visuals);
        let now = ctx.input(|i| i.time);
        if self.title_bar.due(colors, now) {
            #[cfg(windows)]
            let styled = oxytalon_winsec::style_title_bars(&oxytalon_winsec::TitleBar {
                caption: colors.caption,
                text: colors.text,
                dark: colors.dark,
            }) > 0;
            #[cfg(not(windows))]
            let styled = false;
            self.title_bar.applied(colors, now, styled);
        }
        if let Some(at) = self.title_bar.next(now) {
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(at - now));
        }
    }

    /// Keep the shared flow list on the current view's query. Also called
    /// from `view_ui` because a tab or menu click can change `view` after
    /// the frame's start, while the list still holds the old view's rows.
    fn sync_flow_list_view(&mut self) {
        if (self.view == View::SiteMap) != self.list_for_sitemap {
            self.list_for_sitemap = self.view == View::SiteMap;
            self.restart_history(self.history.oldest_first);
        }
    }

    fn view_ui(&mut self, ui: &mut egui::Ui) {
        self.sync_flow_list_view();
        // The Tags ▾ menu follows the transform module's switch.
        let tags = self.modules.shows("transform");
        self.replay_editor.tags_button = tags;
        self.fuzzer.cur_mut().editor.tags_button = tags;
        let oast = Some(self.modules.enabled("oast"));
        self.held_editor.oast = oast;
        self.replay_editor.oast = oast;
        self.fuzzer.cur_mut().editor.oast = oast;
        match self.view {
            View::History => self.history_view(ui),
            View::Proxy => self.intercept_view(ui),
            View::Replay => self.replay_view(ui),
            View::Project => self.project_view(ui),
            View::Agent => self.agent_view(ui),
            View::Findings => self.findings_view(ui),
            View::Search => self.search_view(ui),
            View::Fuzzer => self.fuzzer_view(ui),
            View::Dashboard => self.dashboard_view(ui),
            View::SiteMap => self.sitemap_view(ui),
            View::Decoder => self.decoder_view(ui),
            View::Sessions => self.sessions_view(ui),
            View::WebSockets => self.websockets_view(ui),
            View::Imports => self.imports_view(ui),
            View::Crawler => self.crawl_view(ui),
            View::Sequencer => self.sequencer_view(ui),
            View::Comparer => self.compare_view(ui),
            View::Collaborator => self.collab_view(ui),
            View::Discovery => self.discover_view(ui),
            View::Logger => self.logger_view(ui),
            View::Organizer => self.organizer_view(ui),
            View::Workflows => self.workflows_view(ui),
            View::Playbooks => self.playbooks_view(ui),
            View::Console => self.console_view(ui),
            View::Stepper => self.stepper_view(ui),
            View::Notes => self.notes_view(ui),
            View::Access => self.access_view(ui),
            View::AttackSurface => self.attack_surface_view(ui),
            View::Highlighter => self.highlighter_view(ui),
            View::Auth => self.auth_view(ui),
            View::JsMiner => self.jsminer_view(ui),
            View::Smuggler => self.smuggler_view(ui),
            View::Dom => self.dom_view(ui),
            View::Upload => self.upload_view(ui),
            View::Api => self.api_view(ui),
            View::Browser => self.browser_view(ui),
            View::Components => self.vuln_view(ui),
            View::Transform => self.transform_view(ui),
            View::Marketplace => self.marketplace_view(ui),
            View::Extension => self.ext_tool_view(ui),
        }
    }

    fn after_views(&mut self, ctx: &egui::Context) {
        let ctx = ctx.clone();
        // First, so a dialog a command opens is drawn in this frame.
        self.palette_window(&ctx);
        self.decoder_pickup();
        self.pipes_update(&ctx);
        self.quick_update();
        self.verify_poll();
        self.verify_dialogs(&ctx);
        self.manual_finding_dialog(&ctx);
        self.active_dialog(&ctx);
        self.smuggle_dialog(&ctx);
        self.upload_dialog(&ctx);
        self.dom_dialog(&ctx);
        self.vuln_confirm_dialog(&ctx);
        self.graphql_scan_dialog(&ctx);
        self.mine_dialog(&ctx);
        self.rule_dialog(&ctx);
        self.engagement_dialog(&ctx);
        self.replay_delete_dialog(&ctx);
        self.organizer_dialogs(&ctx);
        self.notes_dialogs(&ctx);
        self.history_dialogs(&ctx);
        self.filter_dialog(&ctx);
        self.ext_action_modal(&ctx);
        self.ext_settings_dialog(&ctx);
        self.appearance_window(&ctx);
        self.shortcuts_window(&ctx);
        self.customise_window(&ctx);
        self.run_panel_window(&ctx);
        // Last: any of the above may need the passphrase.
        self.lock_dialog(&ctx);
        if self.show_log {
            self.log_window(&ctx);
        }
        // After every pane of this frame is shown.
        if let Some(zooms) = crate::panes::apply_wheel(&ctx) {
            self.config.pane_zoom = zooms;
            self.save_config();
        }
        // Switched in any message editor.
        let numbers = crate::editor::line_numbers(&ctx);
        if numbers != self.config.line_numbers {
            self.config.line_numbers = numbers;
            self.save_config();
        }
        if self.backend.is_connected() {
            while let Some(req) = self.history.poll() {
                self.backend.query(req);
            }
        }
    }
}

/// A host for a URL: IPv6 literals in brackets.
/// Every running listener's address (older daemons send only `listen`).
fn listening(p: &pb::ProxyStatusReply) -> String {
    if p.listening.is_empty() {
        p.listen.clone()
    } else {
        p.listening.join(", ")
    }
}

fn url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// A vertical separator as tall as a top-bar button, for rows whose
/// height is not bounded (`ui.separator()` takes all the height left).
pub(super) fn row_separator(ui: &mut egui::Ui) {
    separator_of(ui, crate::panes::z(26.0));
}

/// A separator between status items: as tall as a line of text in a row
/// (`ui.separator()` there takes all the height left, and the top bar
/// grows to it), a plain one in the menu column's status.
fn status_separator(ui: &mut egui::Ui) {
    if ui.layout().is_horizontal() {
        separator_of(ui, ui.spacing().interact_size.y);
    } else {
        ui.separator();
    }
}

/// The Command Palette's button: a dictionary, a closed book with an A on
/// its cover (painted: the magnifier is the Search view's).
fn dictionary_button(ui: &mut egui::Ui, open: bool) -> egui::Response {
    let side = ui.spacing().interact_size.y;
    let r = ui.add(
        egui::Button::new("")
            .selected(open)
            .frame_when_inactive(open)
            .min_size(Vec2::splat(side)),
    );
    r.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, open, "Command Palette"));
    let color = ui.style().interact_selectable(&r, open).text_color();
    // On a 24 by 24 grid.
    let k = side * 0.86 / 24.0;
    let o = r.rect.center() - Vec2::splat(12.0 * k);
    let at = |x: f32, y: f32| o + Vec2::new(x, y) * k;
    let stroke = egui::Stroke::new((2.0 * k).max(1.2), color);
    let p = ui.painter();
    // The cover, rounded at the spine, and the pages' edge at its foot.
    p.add(egui::Shape::closed_line(
        vec![
            at(20.0, 2.0),
            at(6.5, 2.0),
            at(4.7, 2.8),
            at(4.0, 4.5),
            at(4.0, 19.5),
            at(4.7, 21.2),
            at(6.5, 22.0),
            at(20.0, 22.0),
        ],
        stroke,
    ));
    p.add(egui::Shape::line(
        vec![at(4.0, 19.5), at(4.7, 17.8), at(6.5, 17.0), at(20.0, 17.0)],
        stroke,
    ));
    p.add(egui::Shape::line(
        vec![at(8.7, 13.8), at(12.0, 5.6), at(15.3, 13.8)],
        stroke,
    ));
    p.line_segment([at(9.8, 11.0), at(14.2, 11.0)], stroke);
    r
}

fn separator_of(ui: &mut egui::Ui, height: f32) {
    let space = ui.spacing().item_spacing.x;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(space, height), egui::Sense::hover());
    let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
    ui.painter().vline(rect.center().x, rect.y_range(), stroke);
}

/// The message panes' tabs above an editor (Replay, Intercept): "Message"
/// for the editor itself, then a tab per pane with something to show. Not
/// drawn while no pane has anything.
fn pane_tab_row(
    ui: &mut egui::Ui,
    tabs: &mut msg_panes::PaneTabs,
    runs: &msg_panes::PaneRuns,
    response: bool,
) {
    if runs.side(response).next().is_none() && tabs.selected.is_none() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        if ui
            .selectable_label(tabs.selected.is_none(), "Message")
            .on_hover_text("The message itself, to edit")
            .clicked()
        {
            tabs.selected = None;
        }
        tabs.tabs(ui, runs, response);
    });
}
#[cfg(test)]
mod tests {
    #[test]
    fn history_filters_are_ranges() {
        assert_eq!(super::ids_filter(&[]), "");
        assert_eq!(super::ids_filter(&[7]), "id=7");
        assert_eq!(super::ids_filter(&[5, 3, 4, 4]), "id=3-5");
        assert_eq!(super::ids_filter(&[3, 9, 10, 11, 20]), "id=3,9-11,20");
        let many: Vec<i64> = (0..3000).map(|n| n * 2).collect();
        let f = super::ids_filter(&many);
        assert_eq!(f.matches(',').count(), super::FILTER_RANGES - 1);
    }

    #[test]
    fn the_window_and_the_status_name_the_project() {
        assert!(window_title(Some("/work/shop")).starts_with("/work/shop - OxyTalon "));
        assert!(window_title(None).starts_with("OxyTalon "));
        assert_eq!(short_project("/work/shop/"), "shop");
        assert_eq!(short_project(r"C:\Users\PC\oxy-demo"), "oxy-demo");
        assert_eq!(short_project("ssh://me@host/srv/shop"), "shop");
        assert_eq!(short_project(&"é".repeat(40)).chars().count(), 24);
    }

    #[test]
    fn history_can_hide_out_of_scope_flows() {
        assert_eq!(super::history_query(" host:a ", false, false), "host:a");
        assert_eq!(
            super::history_query("", true, false),
            r#"NOT error~"out of scope""#
        );
        assert_eq!(
            super::history_query("host:a OR host:b", true, false),
            r#"(host:a OR host:b) AND NOT error~"out of scope""#
        );
        assert_eq!(
            super::history_query("host:a", true, true),
            r#"(host:a) AND (highlight:* OR comment:*) AND NOT error~"out of scope""#
        );
        assert_eq!(
            super::history_query("", false, true),
            "(highlight:* OR comment:*)"
        );
    }

    use super::*;

    #[test]
    fn sessions_are_marked_by_click_ctrl_and_shift() {
        let order = [10, 11, 12, 13];
        let mut m = std::collections::BTreeSet::new();
        mark_rows(&mut m, &order, None, 11, false, false);
        assert_eq!(m.iter().copied().collect::<Vec<_>>(), [11]);
        mark_rows(&mut m, &order, Some(11), 13, true, false);
        assert_eq!(m.iter().copied().collect::<Vec<_>>(), [11, 13]);
        mark_rows(&mut m, &order, Some(11), 13, true, false);
        assert_eq!(m.iter().copied().collect::<Vec<_>>(), [11]);
        mark_rows(&mut m, &order, Some(10), 12, false, true);
        assert_eq!(m.iter().copied().collect::<Vec<_>>(), [10, 11, 12]);
        mark_rows(&mut m, &order, Some(10), 13, false, false);
        assert_eq!(m.iter().copied().collect::<Vec<_>>(), [13]);
    }

    #[test]
    fn path_column_keeps_the_query() {
        assert_eq!(path_and_query("/a?b=1"), Some("/a?b=1"));
        assert_eq!(path_and_query("http://h:80/a?b=1"), Some("/a?b=1"));
        assert_eq!(path_and_query("http://h"), None);
        assert_eq!(path_and_query("*"), None);
        assert_eq!(View::parse("replay"), Some(View::Replay));
    }
}
