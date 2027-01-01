//! The engine every interface drives. It knows nothing about gRPC, the CLI or
//! MCP: those are clients of the methods here, and each call passes through
//! the same checks.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Error, ErrorCode, Origin, Scope, ScopeLayers};
use oxytalon_net::{Connector, Resolution, Resolver};
use oxytalon_store::{AuditEntry, Engagement, FlowReader, Store, now_ms};
pub use oxytalon_store::{Cipher, FlowRecord, FlowSummary, Query, StoredMessage};
use serde::Serialize;
use tokio::sync::{broadcast, watch};

pub mod access;
pub mod accounts;
pub mod active;
mod active_forms;
pub mod activity;
pub mod agent;
mod agent_names;
mod agent_tokens;
pub mod api_authz;
pub mod api_infer;
pub mod api_undocumented;
pub mod apis;
pub mod auth;
pub mod backup;
pub mod browser_crawl;
pub mod browser_open;
mod ca;
mod code_parts;
pub mod collab_everywhere;
pub mod collaborator;
pub mod compare;
pub mod connection;
pub mod console;
pub mod crawl;
mod data_key;
pub mod defaults;
pub mod discover;
pub mod dom_leads;
pub mod dom_scan;
pub mod encrypt;
pub mod ext_hooks;
pub mod ext_install;
pub mod ext_registry;
pub mod ext_rules;
pub mod ext_settings;
pub mod ext_trust;
pub mod ext_updates;
pub mod ext_views;
pub mod extensions;
pub mod flow_search;
pub mod fuzz_run;
pub mod graphql_scan;
pub mod grpc;
pub mod grpc_reflect;
pub mod hide;
pub mod highlight;
mod hooks;
pub mod import;
pub mod intercept_rules;
pub mod jobs;
pub mod jschunk_fetch;
pub mod jsmap_fetch;
pub mod jsminer;
pub mod jsunpack;
#[doc(hidden)]
pub mod keychain;
pub mod keys;
pub mod listeners;
pub mod lock;
mod lockwatch;
pub mod log_table;
pub mod logger;
pub mod logging;
pub mod manual_finding;
pub mod mine;
pub mod mine_auto;
pub mod miner;
pub mod modules;
pub mod network;
pub mod notes;
pub mod oast;
pub mod oauth_redirect;
mod opening;
pub mod organizer;
pub mod page_pause;
pub mod page_state;
pub mod panes;
pub mod payloads;
pub mod pipes;
pub mod playbook;
pub mod pools;
pub mod presets;
mod profile_sends;
pub mod proxy;
pub mod pwnfox;
mod recovery;
pub mod reflections;
pub mod replay;
pub mod reproduce;
pub mod request_source;
mod resign;
pub mod response_mods;
pub mod retest;
mod rule_transform;
pub mod scan;
mod scan_front;
mod scan_verify;
mod scan_waf;
pub mod script;
pub mod search;
pub mod secrets;
pub mod sequencer;
pub mod session;
pub mod smuggle;
pub mod source_code;
pub mod suppress;
pub mod templates;
pub mod together;
pub mod transform;
pub mod upload;
pub mod vuln;
pub mod vuln_confirm;
pub mod vuln_feed;
pub mod vuln_probe;
pub mod vuln_publish;
pub mod wordlists;
pub mod workflow_chain;
pub mod workflow_debug;
pub(crate) mod workflow_evidence;
pub mod workflow_job;
pub mod workflow_menu;
pub(crate) mod workflow_policy;
pub(crate) mod workflow_reads;
pub(crate) mod workflow_tools;
pub mod workflow_triggers;
pub mod workflows;
pub mod ws;

pub use hooks::{ForwardOptions, HeldItem, InterceptDecision, InterceptSettings, RuleTest};
pub use opening::{Locked, Opening};
pub use oxytalon_http::DecodeInfo;
pub use oxytalon_proxy::PAGE_LABEL;
pub use oxytalon_scan::report::Format as ReportFormat;
pub use oxytalon_store::ReindexProgress;
pub use oxytalon_store::{
    COMMENT_MAX, FlowMark, MARK_MAX, MAX_HEADER_COLUMNS, check_header_names, flow_highlight,
};
pub use oxytalon_store::{
    Finding, FindingCounts, FindingDetail, FindingDiff, FindingFilter, Occurrence,
};
pub use oxytalon_store::{MatchKind, MatchReplaceRule, RuleDirection, RulePart, RuleSpec};
pub use oxytalon_store::{SiteMapPage, SiteNode, StatusCounts};
pub use oxytalon_store::{WsMatchReplaceRule, WsRuleDirection, WsRuleSpec};
pub use proxy::{BrowserLaunch, Listening, Whose};
pub use scan::{CheckView, PassiveStatus, Report, RescanProgress};

/// The administrator-owned system scope file. Deliberately not configurable by
/// flag or environment variable: nothing a tester or agent controls can move it.
#[cfg(unix)]
pub const SYSTEM_SCOPE_PATH: &str = "/etc/oxytalon/scope.json";
#[cfg(windows)]
pub const SYSTEM_SCOPE_PATH: &str = r"C:\ProgramData\OxyTalon\scope.json";

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The file that makes a directory a project.
pub const PROJECT_MARKER: &str = oxytalon_store::DB_FILE;

pub use oxytalon_store::moving::is_project;

/// Create a project directory and return its absolute path.
pub fn create_project(dir: &Path) -> Result<PathBuf, Error> {
    create_project_with(dir, &modules::ModuleChoice::Defaults)
}

/// Create a project directory with a choice of modules (project setup):
/// the agreed defaults, or every module on, or the defaults with changes.
/// Opening an existing project keeps its choice.
pub fn create_project_with(dir: &Path, choice: &modules::ModuleChoice) -> Result<PathBuf, Error> {
    init_project(dir, choice, false).map(|(p, _)| p)
}

/// Create a project as `oxytalon init` does: the module choice, then, with
/// `use_defaults`, the user's defaults for new projects
/// ([`defaults::path`]). A defaults section that does not apply is skipped
/// and reported in the second value, never fatal.
pub fn init_project(
    dir: &Path,
    choice: &modules::ModuleChoice,
    use_defaults: bool,
) -> Result<(PathBuf, Option<defaults::Applied>), Error> {
    create_with(dir, choice, use_defaults, None).map(|(p, a, _)| (p, a))
}

/// Create a project whose data is encrypted, and say who keeps its key,
/// without which nobody can open it.
pub fn init_encrypted(
    dir: &Path,
    choice: &modules::ModuleChoice,
    use_defaults: bool,
    cipher: Cipher,
    place: keys::KeyPlace,
) -> Result<(PathBuf, Option<defaults::Applied>, keys::KeyStatus), Error> {
    let (path, applied, key) = create_with(dir, choice, use_defaults, Some((cipher, place)))?;
    Ok((path, applied, key.expect("an encrypted project has a key")))
}

type Created = (PathBuf, Option<defaults::Applied>, Option<keys::KeyStatus>);

fn create_with(
    dir: &Path,
    choice: &modules::ModuleChoice,
    use_defaults: bool,
    encrypt: Option<(Cipher, keys::KeyPlace)>,
) -> Result<Created, Error> {
    if !is_project(dir) {
        // Owner-only before anything is written into it.
        std::fs::create_dir_all(dir)
            .map_err(|e| Error::internal(format!("cannot create {}: {e}", dir.display())))?;
        #[cfg(windows)]
        restrict_dir(dir)?;
        #[cfg(unix)]
        tighten_project(dir);
    }
    let (mut store, key) = match encrypt {
        None => (Store::create(dir)?, None),
        Some((cipher, place)) => {
            let (store, vault) = data_key::create(dir, cipher, place)?;
            (store, Some(vault.status()))
        }
    };
    modules::write_initial_choice(&mut store, choice)?;
    let applied = use_defaults
        .then(defaults::path)
        .flatten()
        .map(|file| defaults::apply(&mut store, &file));
    let path = std::fs::canonicalize(store.dir()).map_err(|e| Error::internal(e.to_string()))?;
    Ok((path, applied, key))
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    EngagementOpened {
        id: i64,
        name: String,
    },
    WorkingScopeChanged,
    /// The system scope file was added, changed, removed or became unreadable.
    SystemScopeChanged {
        state: String,
    },
    ShuttingDown,
    ProxyStarted {
        listen: String,
    },
    ProxyStopped,
    /// A message is held in the intercept queue.
    InterceptHeld {
        id: u64,
        direction: String,
        method: String,
        host: String,
        port: u16,
        target: String,
        http_version: String,
        /// Whose Intercept holds it; `None` for the shared one.
        person: Option<String>,
    },
    /// A held message left the queue: `forwarded`, `forwarded_edited`,
    /// `dropped`, or `abandoned` (its client went away).
    InterceptReleased {
        id: u64,
        action: String,
        person: Option<String>,
    },
    /// Intercept was turned on or off, or its filter changed.
    InterceptChanged {
        enabled: bool,
        filter: Option<String>,
        responses: bool,
        websockets: bool,
        /// Whose: `None` for the shared one.
        person: Option<String>,
    },
    /// Match-and-replace rules were added, changed, moved or deleted.
    MatchReplaceChanged,
    /// WebSocket match-and-replace rules were added, changed, moved or
    /// deleted.
    WsMatchReplaceChanged,
    /// An agent action waits for a person (see [`agent`]).
    ApprovalRequested {
        id: u64,
        action: String,
        summary: String,
    },
    /// A pending action was approved (and has run) or rejected. The event's
    /// actor is who decided.
    ApprovalDecided {
        id: u64,
        /// `approved` or `rejected`.
        state: String,
        reason: Option<String>,
    },
    /// The agent policy, budget or kill switch changed.
    AgentPolicyChanged {
        mode: String,
        max_requests_per_hour: u32,
        stopped: bool,
    },
    /// A job was created, changed state or made progress (at most every
    /// [`jobs::PROGRESS_EVERY`] while it runs).
    JobUpdated {
        id: i64,
        /// `fuzz` or `race`.
        kind: String,
        state: String,
        total: u64,
        sent: u64,
        refused: u64,
        errors: u64,
        message: Option<String>,
    },
    /// A session profile was created, changed or deleted.
    SessionChanged {
        name: String,
    },
    /// A flow was stored. Text fields are cut to [`oxytalon_store::SUMMARY_TEXT_MAX`] bytes.
    FlowRecorded {
        id: i64,
        method: String,
        host: String,
        path: String,
        status: Option<u16>,
        origin: String,
    },
    /// The passive scanner created a finding, or one marked fixed was seen
    /// again (`reopened`). Not sent for further occurrences of a finding.
    FindingRaised {
        id: i64,
        check_id: String,
        title: String,
        severity: String,
        host: String,
        flow_id: i64,
        reopened: bool,
    },
    /// A finding's status was changed.
    FindingChanged {
        id: i64,
        status: String,
    },
    /// The modules, or what they register, changed (clients ask
    /// [`Engine::modules`] again).
    ModulesChanged,
    /// The Highlighter's rules changed.
    HighlightRulesChanged,
    /// The interception rule tables changed.
    InterceptRulesChanged,
    /// The project CA was imported or regenerated.
    CaChanged,
    /// The saved proxy listener table changed.
    ProxyListenersChanged,
    /// The history logging settings changed (`proxy.logging`).
    ProxyLoggingChanged,
    /// The response modification settings changed (`proxy.response_mods`).
    ResponseModsChanged,
    /// The HTTP version and connection settings changed (`proxy.connection`).
    ProxyConnectionChanged,
    /// The findings' suppression rules changed (and were applied).
    SuppressRulesChanged,
    /// The resource pool table changed (`resource.pools`).
    ResourcePoolsChanged,
    /// Saved searches or the state of their alerts changed.
    SavedSearchesChanged,
    /// A saved search found something new (see [`search`]).
    SearchAlert {
        search_id: i64,
        name: String,
        new: u64,
    },
    /// A passive check was enabled or disabled.
    CheckChanged {
        id: String,
        enabled: bool,
    },
    /// An OAST payload received a callback (see [`collaborator`]).
    OastInteraction {
        id: i64,
        payload_id: String,
        kind: String,
        remote_addr: String,
        label: Option<String>,
        job_id: Option<i64>,
        /// After the scan that sent it stopped polling.
        late: bool,
    },
    /// An Organizer item was saved, changed or deleted (`item`), or a
    /// collection was created, changed or deleted (`collection`).
    OrganizerChanged {
        item: Option<i64>,
        collection: Option<String>,
    },
    /// A note was written, changed or deleted.
    NotesChanged {
        id: i64,
    },
    /// A linked browser said what sent these flows (see [`request_source`]).
    /// It may come before or after their `FlowRecorded`.
    FlowSourcesKnown {
        flows: Vec<FlowSource>,
    },
    /// A linked browser saw pages use text from outside them, or the leads
    /// were cleared (see [`dom_leads`]).
    DomLeadsChanged {
        /// Leads that were not known before.
        new: u64,
    },
    /// Somebody changed something that people edit; the event's actor is who.
    /// See [`together`].
    Saved {
        /// A setting's key, or an item such as `replay:3`.
        thing: String,
        /// The number of the change.
        change: u64,
    },
    /// Somebody opened or closed something (`Engine::open_now`).
    OpenChanged,
    /// An agent made a call, or the daemon wrote a line in its log; the
    /// event's actor is who. See [`activity`].
    ServerActivity {
        /// `call` or `server`, with its id on the timeline.
        kind: &'static str,
        id: i64,
        at_ms: i64,
        name: String,
        detail: String,
        result: String,
    },
}

/// What a flow list shows of a flow's source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlowSource {
    pub id: i64,
    pub sent_by: String,
    pub page: String,
    /// 0: no tab.
    pub tab: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub seq: u64,
    pub ts_ms: i64,
    pub actor: String,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub version: &'static str,
    pub project: PathBuf,
    pub pid: u32,
    pub started_ms: i64,
    pub scope: ScopeLayers,
    pub engagement: Option<EngagementInfo>,
    /// The proxy's listen address, when it is running.
    pub proxy_listen: Option<String>,
    /// Who holds the key of the stored secrets, and whether it is there.
    pub keys: keys::KeyStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngagementInfo {
    pub id: i64,
    pub name: String,
    pub created_ms: i64,
    pub created_by: String,
}

impl From<&Engagement> for EngagementInfo {
    fn from(e: &Engagement) -> Self {
        Self {
            id: e.id,
            name: e.name.clone(),
            created_ms: e.created_ms,
            created_by: e.created_by.clone(),
        }
    }
}

/// Where the system scope layer comes from.
#[derive(Clone)]
pub enum SystemScopeSource {
    /// Read from a file and re-read every [`SYSTEM_SCOPE_POLL`] while the engine runs.
    File(PathBuf),
    /// A fixed value (tests and embedding).
    Fixed(SystemScope),
}

/// How often the system scope file is re-read.
pub const SYSTEM_SCOPE_POLL: Duration = Duration::from_secs(2);

/// The lock file that makes one engine (daemon or one-shot) own a project.
pub fn lock_path(project: &Path) -> PathBuf {
    project.join("run").join("engine.lock")
}

/// Flow listing limits: the default page size and the most one call returns.
pub const DEFAULT_FLOW_LIMIT: usize = 50;
/// Most levels one site map call walks.
pub const MAX_SITEMAP_DEPTH: usize = 16;
pub const MAX_FLOW_LIMIT: usize = 1000;
/// Byte cap per head or body returned by [`Engine::get_flow`], and its ceiling.
pub const DEFAULT_FLOW_BYTES: usize = 64 << 10;
pub const MAX_FLOW_BYTES: usize = 512 << 10;
/// Flows decoded per [`Engine::reindex_flows`] call by default, and the most.
pub const DEFAULT_REINDEX_BATCH: usize = 500;
pub const MAX_REINDEX_BATCH: usize = 5000;

/// What [`Engine::list_flows`] lists.
#[derive(Debug, Clone, Default)]
pub struct FlowListing<'a> {
    pub query: &'a str,
    /// 0 means [`DEFAULT_FLOW_LIMIT`]; at most [`MAX_FLOW_LIMIT`].
    pub limit: usize,
    /// Go on after this flow of the listing.
    pub after: Option<i64>,
    /// Oldest first, or the smallest value first when sorted.
    pub oldest_first: bool,
    /// Headers whose values each row carries (`Server`, `req:Authorization`).
    pub headers: &'a [String],
    /// A column to order by (see `oxytalon_store::FlowSort`); empty for id.
    pub sort: &'a str,
    /// Order by id all the same and give each row its key in that order.
    pub by_id: bool,
}

/// One page of a flow listing.
#[derive(Debug, Clone, Serialize)]
pub struct FlowPage {
    pub flows: Vec<FlowSummary>,
    /// Pass as `after` to get the next page; `None` when this page was not full.
    pub next_after: Option<i64>,
}

/// A slice of a head or body: `data` is `total_len` bytes from `offset` on,
/// cut at the byte cap. `truncated` means more bytes follow `data`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Part {
    #[serde(skip)]
    pub data: Vec<u8>,
    pub offset: u64,
    pub total_len: u64,
    pub truncated: bool,
}

impl Part {
    fn slice(bytes: &[u8], offset: u64, max: usize) -> Self {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let end = start.saturating_add(max).min(bytes.len());
        Self {
            data: bytes[start..end].to_vec(),
            offset,
            total_len: bytes.len() as u64,
            truncated: end < bytes.len(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MessageDetail {
    pub head: Part,
    pub body: Part,
    /// Response or request media type, lower case, without parameters.
    pub content_type: Option<String>,
    pub body_hash: Option<String>,
    /// The producer cut the body at its capture limit, before it was stored.
    pub body_capture_truncated: bool,
    /// With a decoded view: the body with chunked framing and content
    /// codings undone, sliced like `body`.
    pub decoded_body: Option<Part>,
    /// With a decoded view: what was undone, and what was not and why.
    pub decoding: Option<oxytalon_http::DecodeInfo>,
    /// HTTP/2 trailers, whole (empty: none).
    pub trailers: Vec<u8>,
}

/// A stored flow with (capped) raw heads and bodies.
#[derive(Debug, Clone, Serialize)]
pub struct FlowDetail {
    /// Metadata. Its `request` and `response` heads are moved into the parts below.
    pub flow: FlowRecord,
    pub request: MessageDetail,
    pub response: Option<MessageDetail>,
    /// The request as received, when a hook stage changed it.
    pub original_request: Option<MessageDetail>,
    /// The response as received, when a hook stage changed it.
    pub original_response: Option<MessageDetail>,
    /// What in a page sent it, when a linked browser said so.
    pub source: Option<oxytalon_model::RequestSource>,
}

/// Parse a flow query, for interfaces that want to validate one up front.
pub fn parse_query(q: &str) -> Result<Query, Error> {
    Ok(Query::parse(q)?)
}

fn cut(mut s: String) -> String {
    let max = oxytalon_store::SUMMARY_TEXT_MAX;
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

pub struct Engine {
    store: Mutex<Store>,
    /// Separate read connection, so slow flow queries never block recording.
    reader: Mutex<FlowReader>,
    /// Held for the engine's lifetime; the OS releases it if the process dies.
    _lock: Arc<std::fs::File>,
    scope_tx: watch::Sender<Arc<ScopeLayers>>,
    events: broadcast::Sender<Event>,
    seq: AtomicU64,
    connector: Connector,
    /// The key of the stored secrets (see [`keys`]).
    keys: Arc<keys::ProjectVault>,
    /// The network settings the connector follows (see [`network`]).
    net_tx: watch::Sender<Arc<oxytalon_net::NetConfig>>,
    started_ms: i64,
    project: PathBuf,
    ca: Mutex<Option<Arc<oxytalon_proxy::CaHandle>>>,
    /// Running proxy listeners: the one `start_proxy` starts (no name) and
    /// saved ones from the listener table (see [`listeners`]).
    proxy: Mutex<Vec<proxy::Running>>,
    /// The OAST backend, started on first use (see [`oast`]).
    oast: Mutex<Option<oast::OastSession>>,
    /// Serializes starting the OAST backend.
    oast_start: tokio::sync::Mutex<()>,
    /// Bumped when the OAST session is stopped, so a start racing with a
    /// reconfiguration does not install a stale backend.
    oast_generation: AtomicU64,
    /// Stored API models with their routers, loaded on first use and
    /// dropped when a model is stored or deleted (see [`apis`]).
    api_models: Mutex<Option<Arc<apis::Models>>>,
    /// The script last taken apart, for the pages that follow (see
    /// [`jsunpack`]).
    unpacked: Mutex<Option<jsunpack::Kept>>,
    /// Enabled match-and-replace rules, compiled, in order.
    rules: Mutex<hooks::SharedRules>,
    /// Enabled WebSocket match-and-replace rules, compiled, in order.
    ws_rules: Mutex<hooks::SharedWsRules>,
    intercept: Mutex<hooks::Intercept>,
    /// Agent policy, approval queue and budgets.
    agents: Mutex<agent::AgentState>,
    /// New host names a person let agents look up.
    approved_names: Mutex<std::collections::BTreeSet<String>>,
    /// Running jobs' control handles.
    jobs: Mutex<jobs::LiveJobs>,
    /// Hosts a throttled fuzz job paused (`host:port` to until when), so
    /// every fuzz job to that host waits too.
    host_pauses: Mutex<fuzz_run::HostPauses>,
    /// Workflow debug sessions (paused or live runs).
    workflow_debug: Mutex<workflow_debug::Sessions>,
    /// Requests each workflow sent today, for its policy's daily cap.
    workflow_daily: Mutex<workflow_policy::DailyCounts>,
    /// Live shared budgets of the resource pools in use, by pool name, so
    /// every job on a pool draws from one concurrency and rate budget
    /// (`crate::pools`).
    pool_budgets: Mutex<std::collections::HashMap<String, Arc<fuzz_run::PoolBudget>>>,
    /// The default pool's budget, which jobs without a pool stay under.
    team: fuzz_run::Team,
    /// The passive scanner's queue, checks and counters.
    passive: scan::Passive,
    /// The modules and what they register.
    registry: modules::Registry,
    /// Which modules this project switched on, and which may be loaded.
    module_state: Mutex<modules::ModuleState>,
    /// Loaded WebAssembly extensions.
    extensions: Mutex<extensions::ExtRuntime>,
    /// Workflows run on every scanned flow, compiled.
    workflow_hooks: Mutex<Arc<Vec<workflows::LiveHook>>>,
    workflow_triggers: Mutex<workflow_triggers::Runtime>,
    /// The Highlighter's rules, compiled.
    highlight: Mutex<Arc<highlight::LiveRules>>,
    /// How long a message waits for one extension hook; unset outside tests
    /// ([`ext_hooks::HOOK_WAIT`]).
    hook_wait: std::sync::OnceLock<std::time::Duration>,
    /// History logging settings, live, and what was not recorded.
    logging: logging::LoggingState,
    response_mods: response_mods::ModsState,
    /// HTTP version and connection forcing, live.
    connection: connection::ConnectionState,
    /// PwnFox container colours, live.
    pwnfox: pwnfox::PwnFoxState,
    /// Other accounts that may use the project, live.
    accounts: accounts::AccountsState,
    request_sources: request_source::Sources,
    /// Linked browsers that answer questions about their pages.
    browsers: Mutex<page_state::Browsers>,
    /// Links that open a stored message in a browser (`browser_open`).
    opens: Mutex<browser_open::Opens>,
    together: together::State,
    /// One new place to pause at a time, so that each gets its own number.
    pausing: tokio::sync::Mutex<()>,
    collab_ew: collab_everywhere::CollabEverywhereState,
    /// Session profiles in use: live state and tracked hosts.
    sessions: Mutex<session::Sessions>,
    /// Connections replay sessions keep open for reuse.
    replay_pool: Arc<oxytalon_replay::Pool>,
    /// Automatic Param Miner: settings, daily count and the running job.
    auto: mine_auto::AutoState,
    ext_updates: ext_updates::State,
    vuln_feed: vuln_feed::State,
    /// Running shell consoles (see [`console`]).
    consoles: Mutex<console::Consoles>,
    /// The passphrase lock (see [`lock`]).
    keeper: lock::Keeper,
    /// Who holds `store` and `reader` now (see [`lockwatch`]).
    store_held: lockwatch::Holder,
    reader_held: lockwatch::Holder,
}

impl lockwatch::Watched for Engine {
    fn holders(&self) -> [(&'static str, &lockwatch::Holder); 2] {
        [("store", &self.store_held), ("reader", &self.reader_held)]
    }
}

/// Read the system scope file. Absent is fine; present-but-unusable refuses all traffic.
pub fn load_system_scope(path: &Path) -> SystemScope {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SystemScope::Absent,
        Err(e) => SystemScope::Unreadable(e.to_string()),
        Ok(text) => match serde_json::from_str::<Scope>(&text) {
            Ok(s) => match s.validate() {
                Ok(()) => SystemScope::Present(s),
                Err(e) => SystemScope::Unreadable(e.to_string()),
            },
            Err(e) => SystemScope::Unreadable(format!("parse error: {e}")),
        },
    }
}

fn system_state(s: &SystemScope) -> &'static str {
    match s {
        SystemScope::Absent => "absent",
        SystemScope::Present(_) => "present",
        SystemScope::Unreadable(_) => "unreadable",
    }
}

/// Windows: give a directory the owner-only ACL (current user and SYSTEM,
/// protected, inherited by everything inside): the counterpart of mode 0700.
#[cfg(windows)]
fn restrict_dir(dir: &Path) -> Result<(), Error> {
    oxytalon_winsec::restrict_to_owner(dir, true)
        .map(|_| ())
        .map_err(|e| Error::internal(format!("cannot make {} owner-only: {e}", dir.display())))
}

/// Windows: make an existing project owner-only, logging what changed.
/// Projects created before this release (or copied in) inherited the ACL of
/// their parent directory, which outside the user profile usually lets every
/// local user read the CA key. The project directory's entries reach
/// everything inside (`project.db`, `blobs/`, ...) that has no protected ACL
/// of its own; `ca/`, `run/` and the keys are then made owner-only
/// explicitly. A failure is logged, not fatal: the project stays usable.
#[cfg(windows)]
fn tighten_project(project: &Path) {
    let ca = project.join("ca");
    let targets = [
        (project.to_path_buf(), true),
        (ca.clone(), true),
        (project.join("run"), true),
        (ca.join("ca.key.pem"), false),
        (ca.join("leaf.key.pem"), false),
    ];
    for (path, container) in targets {
        if !path.exists() {
            continue;
        }
        match oxytalon_winsec::restrict_to_owner(&path, container) {
            Ok(None) => {}
            Ok(Some(before)) => {
                let after = oxytalon_winsec::path_dacl(&path).unwrap_or_else(|e| e.to_string());
                tracing::warn!(path = %path.display(), %before, %after, "made owner-only (this user and SYSTEM)");
            }
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "cannot make owner-only")
            }
        }
    }
}

/// Unix: make the project directory owner-only (mode 0700). The database and
/// the bodies in it are readable by whoever can enter it, and home
/// directories often let every account in. A failure is logged, not fatal.
/// A directory that everybody shares on purpose (sticky, as `/tmp` is) stays
/// as it is.
#[cfg(unix)]
fn tighten_project(project: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = match std::fs::metadata(project) {
        Ok(m) => m.permissions().mode(),
        Err(_) => return,
    };
    if mode & 0o077 == 0 {
        return;
    }
    let path = project.display();
    if mode & 0o1000 != 0 {
        tracing::warn!(%path, "other accounts can read this project: its directory is shared");
        return;
    }
    match std::fs::set_permissions(project, std::fs::Permissions::from_mode(0o700)) {
        Ok(()) => tracing::info!(%path, before = format!("{:o}", mode & 0o7777), "made owner-only"),
        Err(e) => tracing::warn!(%path, error = %e, "cannot make owner-only"),
    }
}

/// Whether an engine holds the project, a daemon that is still ending too.
pub fn is_in_use(project: &Path) -> bool {
    std::fs::File::options()
        .write(true)
        .open(lock_path(project))
        .is_ok_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
}

/// Take the project's engine lock, or fail if another engine holds it.
fn lock_project(project: &Path) -> Result<std::fs::File, Error> {
    let path = lock_path(project);
    let dir = path.parent().expect("lock has a parent");
    std::fs::create_dir_all(dir).map_err(|e| Error::internal(format!("{}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::internal(format!("{}: {e}", dir.display())))?;
    }
    #[cfg(windows)]
    restrict_dir(dir)?;
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| Error::internal(format!("{}: {e}", path.display())))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::new(
            ErrorCode::Conflict,
            "another OxyTalon engine (a daemon or a --oneshot command) is using this project",
        )),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(Error::internal(format!("{}: {e}", path.display())))
        }
    }
}

impl Engine {
    /// Open a project and take its lock. `mode` is recorded in the audit log
    /// (`daemon` or `oneshot`). Must be called inside a Tokio runtime when the
    /// system scope comes from a file, so it can be watched.
    pub fn open(
        project: &Path,
        system: SystemScopeSource,
        resolver: Resolver,
        mode: &str,
    ) -> Result<Arc<Self>, Error> {
        Self::open_with(project, system, resolver, mode, keys::KeyPlace::Account)
    }

    /// The same with keys kept somewhere else, for tests.
    #[doc(hidden)]
    pub fn open_with(
        project: &Path,
        system: SystemScopeSource,
        resolver: Resolver,
        mode: &str,
        place: keys::KeyPlace,
    ) -> Result<Arc<Self>, Error> {
        match opening::start(project, system, resolver, mode, place)? {
            opening::Opening::Open(engine) => Ok(engine),
            opening::Opening::Locked(l) => Err(l.refusal()),
        }
    }

    /// Run on a store that was just opened, by whoever has the project's lock.
    fn run(
        project: &Path,
        (mut store, keys): (Store, Arc<keys::ProjectVault>),
        lock: Arc<std::fs::File>,
        system: SystemScopeSource,
        resolver: Resolver,
        mode: &str,
    ) -> Result<Arc<Self>, Error> {
        if store.is_encrypted() {
            activity::keep_text_out_of_the_log();
        }
        store.set_decode_limits(oxytalon_proxy::ProxyConfig::default().decode);
        keys::open(&keys, &mut store)?;
        // Jobs a previous engine left live cannot continue.
        store.interrupt_jobs()?;
        let reader = store.flow_reader()?;
        let rules = hooks::compile_all(&store.match_replace_rules()?);
        let ws_rules = hooks::compile_ws_all(&store.ws_match_replace_rules()?);
        let agent_policy = agent::load_policy(&store)?;
        let disabled_checks = scan::load_disabled(&store)?;
        let module_state = modules::ModuleState::load(&store)?;
        let (system_scope, watch_path) = match system {
            SystemScopeSource::File(p) => (load_system_scope(&p), Some(p)),
            SystemScopeSource::Fixed(s) => (s, None),
        };
        let layers = ScopeLayers {
            system: system_scope,
            engagement: store.current_engagement()?.map(|e| e.scope),
            working: store.working_scope()?,
        };
        let (scope_tx, scope_rx) = watch::channel(Arc::new(layers));
        let (net_tx, net_rx) = watch::channel(Arc::new(network::load(&store)?));
        let (events, _) = broadcast::channel(1024);
        let engine = Arc::new(Self {
            store: Mutex::new(store),
            reader: Mutex::new(reader),
            _lock: lock,
            scope_tx,
            events,
            seq: AtomicU64::new(0),
            connector: Connector::new(scope_rx, resolver).with_net(net_rx),
            net_tx,
            keys,
            started_ms: now_ms(),
            project: project.to_path_buf(),
            ca: Mutex::new(None),
            proxy: Mutex::new(Vec::new()),
            oast: Mutex::new(None),
            oast_start: tokio::sync::Mutex::new(()),
            oast_generation: AtomicU64::new(0),
            api_models: Mutex::new(None),
            unpacked: Mutex::new(None),
            rules: Mutex::new(Arc::new(rules)),
            ws_rules: Mutex::new(Arc::new(ws_rules)),
            intercept: Mutex::new(hooks::Intercept::default()),
            approved_names: Mutex::default(),
            agents: Mutex::new(agent::AgentState::new(agent_policy)),
            jobs: Mutex::new(jobs::LiveJobs::new()),
            host_pauses: Mutex::new(fuzz_run::HostPauses::new()),
            workflow_debug: Mutex::new(workflow_debug::Sessions::default()),
            workflow_daily: Mutex::new(std::collections::HashMap::new()),
            pool_budgets: Mutex::new(std::collections::HashMap::new()),
            team: fuzz_run::Team::default(),
            passive: scan::Passive::new(disabled_checks),
            workflow_hooks: Mutex::new(Arc::new(Vec::new())),
            workflow_triggers: Mutex::new(workflow_triggers::Runtime::default()),
            highlight: Mutex::new(Arc::new(highlight::LiveRules::default())),
            hook_wait: std::sync::OnceLock::new(),
            logging: logging::LoggingState::default(),
            response_mods: response_mods::ModsState::default(),
            connection: connection::ConnectionState::default(),
            pwnfox: pwnfox::PwnFoxState::default(),
            accounts: accounts::AccountsState::default(),
            request_sources: request_source::Sources::default(),
            browsers: Default::default(),
            opens: Default::default(),
            together: together::State::default(),
            pausing: Default::default(),
            collab_ew: collab_everywhere::CollabEverywhereState::default(),
            registry: modules::Registry::builtin(),
            module_state: Mutex::new(module_state),
            extensions: Mutex::new(extensions::ExtRuntime::default()),
            sessions: Mutex::new(session::Sessions::default()),
            replay_pool: Arc::new(oxytalon_replay::Pool::new()),
            auto: mine_auto::AutoState::default(),
            ext_updates: ext_updates::State::default(),
            vuln_feed: vuln_feed::State::default(),
            consoles: Mutex::new(console::Consoles::default()),
            keeper: lock::Keeper::new(lock::default_file()),
            store_held: lockwatch::Holder::default(),
            reader_held: lockwatch::Holder::default(),
        });
        let weak = Arc::downgrade(&engine);
        engine
            .connector
            .set_name_gate(move |actor, host, port| match weak.upgrade() {
                Some(e) => e.may_look_up(actor, host, port),
                None => Ok(()),
            });
        lockwatch::start(&engine);
        engine.tell_changes();
        engine.load_session_tracking()?;
        engine.load_workflow_hooks()?;
        engine.load_workflow_triggers()?;
        engine.load_highlight_rules()?;
        // Before what asks who is on the list.
        engine.load_accounts()?;
        engine.load_default_pool()?;
        engine.load_intercept_rules()?;
        engine.load_logging()?;
        engine.load_response_mods()?;
        engine.load_connection()?;
        engine.load_pwnfox()?;
        engine.load_collab_everywhere()?;
        engine.sync_extensions();
        scan::start(&engine)?;
        engine.load_miner_auto()?;
        engine.watch_lock_file()?;
        mine_auto::start(&engine);
        workflow_triggers::start(&engine);
        ext_updates::start(&engine);
        vuln_feed::start(&engine);
        search::start(&engine);
        secrets::start(&engine);
        engine.store().append_audit(
            &Origin::System,
            "engine.start",
            &serde_json::json!({ "pid": std::process::id(), "mode": mode }),
            "ok",
        )?;
        if let Some(path) = watch_path {
            tokio::spawn(watch_system_scope(Arc::downgrade(&engine), path));
        }
        Ok(engine)
    }

    /// Replace the system layer if it differs from the current one.
    fn update_system_scope(&self, next: SystemScope) {
        let changed = self.scope_tx.send_if_modified(|l| {
            if l.system == next {
                return false;
            }
            let mut layers = (**l).clone();
            layers.system = next.clone();
            *l = Arc::new(layers);
            true
        });
        if changed {
            let state = system_state(&next).to_string();
            tracing::warn!(%state, "system scope changed");
            let _ = self.store().append_audit(
                &Origin::System,
                "scope.system.changed",
                &serde_json::json!({ "system": next }),
                "ok",
            );
            self.publish(&Origin::System, EventKind::SystemScopeChanged { state });
        }
    }

    #[track_caller]
    fn store(&self) -> lockwatch::Held<'_, Store> {
        lockwatch::Held::lock(&self.store, &self.store_held)
    }

    #[track_caller]
    fn reader(&self) -> lockwatch::Held<'_, FlowReader> {
        lockwatch::Held::lock(&self.reader, &self.reader_held)
    }

    fn publish(&self, actor: &Origin, kind: EventKind) {
        self.publish_as(actor.to_string(), kind);
    }

    fn publish_as(&self, actor: String, kind: EventKind) {
        let event = Event {
            seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1,
            ts_ms: now_ms(),
            actor,
            kind,
        };
        // No subscribers is not an error.
        let _ = self.events.send(event);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    /// The one outbound path for every tool.
    pub fn connector(&self) -> &Connector {
        &self.connector
    }

    pub fn status(&self) -> Result<Status, Error> {
        let store = self.store();
        Ok(Status {
            version: VERSION,
            project: store.dir().to_path_buf(),
            pid: std::process::id(),
            started_ms: self.started_ms,
            scope: (**self.scope_tx.borrow()).clone(),
            engagement: store
                .current_engagement()?
                .as_ref()
                .map(EngagementInfo::from),
            proxy_listen: self.proxy_listen().map(|a| a.to_string()),
            keys: self.key_status(),
        })
    }

    pub fn new_engagement(
        &self,
        actor: &Origin,
        name: &str,
        scope: Scope,
    ) -> Result<EngagementInfo, Error> {
        agent::human_only(actor, "open engagements")?;
        if name.trim().is_empty() {
            return Err(Error::invalid("an engagement needs a name"));
        }
        let engagement = self.store().new_engagement(actor, name.trim(), &scope)?;
        self.scope_tx.send_modify(|l| {
            let mut next = (**l).clone();
            next.engagement = Some(scope);
            next.working = None;
            *l = Arc::new(next);
        });
        tracing::info!(id = engagement.id, name = %engagement.name, %actor, "engagement opened");
        self.publish(
            actor,
            EventKind::EngagementOpened {
                id: engagement.id,
                name: engagement.name.clone(),
            },
        );
        Ok(EngagementInfo::from(&engagement))
    }

    pub fn set_working_scope(&self, actor: &Origin, scope: Option<Scope>) -> Result<(), Error> {
        agent::human_only(actor, "change scope")?;
        if self.scope_tx.borrow().engagement.is_none() {
            return Err(Error::invalid(
                "open an engagement before setting a working scope",
            ));
        }
        self.store().set_working_scope(actor, scope.as_ref())?;
        self.scope_tx.send_modify(|l| {
            let mut next = (**l).clone();
            next.working = scope;
            *l = Arc::new(next);
        });
        self.publish(actor, EventKind::WorkingScopeChanged);
        Ok(())
    }

    /// Store a captured flow and publish a [`EventKind::FlowRecorded`] summary.
    ///
    /// Producers (the proxy first) call this for every completed or failed
    /// exchange. Flows are records of traffic, not state changes by a caller,
    /// so they are not written to the audit log; each carries its origin.
    pub fn record_flow(
        &self,
        flow: oxytalon_model::NewFlow,
    ) -> Result<oxytalon_model::FlowId, Error> {
        self.record_flow_from(flow, None)
    }

    /// [`record_flow`](Self::record_flow) for a request a job sent. The flow
    /// names its job from the start, so that it is never taken for a request
    /// sent outside one (see [`Engine::sends`]).
    pub(crate) fn record_job_flow(
        &self,
        flow: oxytalon_model::NewFlow,
        job: i64,
    ) -> Result<i64, Error> {
        let source = oxytalon_store::FlowSource {
            component: self.store().component_of_job(job)?,
            job_id: Some(job),
            ..Default::default()
        };
        Ok(self.record_flow_from(flow, Some(&source))?.0)
    }

    /// [`record_flow`](Self::record_flow) with the flow tagged with its
    /// source before the passive scanner sees it (so the scanner can tell
    /// the browser crawler's traffic from the tools' own probes).
    pub fn record_flow_from(
        &self,
        flow: oxytalon_model::NewFlow,
        source: Option<&oxytalon_store::FlowSource>,
    ) -> Result<oxytalon_model::FlowId, Error> {
        let id = self.store().insert_flow_from(&flow, source)?;
        self.pwnfox_highlight(id.0, &flow.hooks);
        self.collab_everywhere_link(id.0, &flow.hooks);
        let person = source.and_then(|s| s.person.as_deref());
        self.after_hooks(Some(id.0), &flow, person);
        self.track_session_cookies(&flow);
        // After storage, off this thread: never slows the producer.
        self.passive.submit(id.0);
        let path = oxytalon_store::path_of(&flow.target).to_string();
        self.publish(
            &flow.origin,
            EventKind::FlowRecorded {
                id: id.0,
                method: cut(flow.method),
                host: cut(flow.host),
                path: cut(path),
                status: flow.status,
                origin: flow.origin.to_string(),
            },
        );
        Ok(id)
    }

    /// Flows matching `query`, newest first unless `oldest_first`. `limit` 0
    /// means [`DEFAULT_FLOW_LIMIT`]; at most [`MAX_FLOW_LIMIT`] are returned.
    /// `after` continues from a previous page's `next_after`.
    pub fn query_flows(
        &self,
        query: &str,
        limit: usize,
        after: Option<i64>,
        oldest_first: bool,
    ) -> Result<FlowPage, Error> {
        self.list_flows(&FlowListing {
            query,
            limit,
            after,
            oldest_first,
            ..Default::default()
        })
    }

    /// [`query_flows`](Self::query_flows) with header values and in the
    /// order of a column.
    pub fn list_flows(&self, l: &FlowListing<'_>) -> Result<FlowPage, Error> {
        let q = self.flow_query(l.query)?;
        let sort = oxytalon_store::FlowSort::parse(l.sort)?;
        let limit = match l.limit {
            0 => DEFAULT_FLOW_LIMIT,
            n => n.min(MAX_FLOW_LIMIT),
        };
        let page = oxytalon_store::Page {
            after: l.after,
            limit,
            oldest_first: l.oldest_first,
        };
        let reader = self.reader();
        let mut flows = match &sort {
            Some(s) if !l.by_id => reader.query_sorted(&q, page, s)?,
            _ => reader.query(&q, page)?,
        };
        if let (Some(s), true) = (&sort, l.by_id) {
            reader.fill_sort_keys(&mut flows, s)?;
        }
        reader.fill_headers(&mut flows, l.headers)?;
        drop(reader);
        let next_after = (flows.len() == limit)
            .then(|| flows.last().map(|f| f.id))
            .flatten();
        Ok(FlowPage { flows, next_after })
    }

    /// The site map of the stored flows matching `filter`: hosts, or the
    /// path tree of `host` under `under`, `depth` levels deep (at most
    /// [`MAX_SITEMAP_DEPTH`]). See `oxytalon_store::sitemap` for the bounds.
    #[allow(clippy::too_many_arguments)]
    pub fn site_map(
        &self,
        filter: &str,
        host: Option<&str>,
        under: &str,
        depth: usize,
        limit: usize,
        after: Option<String>,
        max_flows: usize,
    ) -> Result<oxytalon_store::SiteMapPage, Error> {
        let q = oxytalon_store::SiteMapQuery {
            query: self.flow_query(filter)?,
            host: host.map(str::to_string),
            under: under.to_string(),
            depth: depth.clamp(1, MAX_SITEMAP_DEPTH),
            limit,
            after,
            max_flows,
        };
        self.reader().site_map(&q)
    }

    /// Whether flow `id` matches `query` (for filtered live tails).
    pub fn flow_matches(&self, query: &Query, id: i64) -> Result<bool, Error> {
        self.reader().matches(query, id)
    }

    /// One flow with its raw heads and bodies. Each head and body is returned
    /// from byte `offset` on, at most `max_bytes` of it (0 means
    /// [`DEFAULT_FLOW_BYTES`]; never more than [`MAX_FLOW_BYTES`]); call again
    /// with a larger offset to read the rest.
    pub fn get_flow(&self, id: i64, max_bytes: usize, offset: u64) -> Result<FlowDetail, Error> {
        self.get_flow_view(id, max_bytes, offset, false)
    }

    /// [`Self::get_flow`], and with `decoded` also each body with chunked
    /// framing and content codings undone (`decoded_body`, sliced the same
    /// way) and what was undone (`decoding`). The raw bytes are unchanged.
    pub fn get_flow_view(
        &self,
        id: i64,
        max_bytes: usize,
        offset: u64,
        decoded: bool,
    ) -> Result<FlowDetail, Error> {
        self.flow_view(id, max_bytes, offset, decoded, None)
    }

    fn flow_view(
        &self,
        id: i64,
        max_bytes: usize,
        offset: u64,
        decoded: bool,
        hide: Option<&hide::Hider>,
    ) -> Result<FlowDetail, Error> {
        let max = match max_bytes {
            0 => DEFAULT_FLOW_BYTES,
            n => n.min(MAX_FLOW_BYTES),
        };
        let limits = self.decode_limits();
        let reader = self.reader();
        let mut flow = reader.flow(id)?;
        let detail = |m: &mut StoredMessage| -> Result<MessageDetail, Error> {
            let head = std::mem::take(&mut m.head);
            // Only read the blob if the requested range reaches into it, or
            // the decoded view needs it.
            let whole = decoded || hide.is_some();
            let body = if offset < m.body_len || (whole && m.body_len > 0) {
                reader.body(m.body_hash.as_deref())?
            } else {
                Vec::new()
            };
            let mut body_part = Part::slice(&body, offset, max);
            body_part.total_len = m.body_len.max(body.len() as u64);
            let (decoded_body, decoding) = if decoded {
                let d = oxytalon_http::decode_message(&head, &body, m.body_truncated, &limits);
                (Some(Part::slice(&d.body, offset, max)), Some(d.info()))
            } else {
                (None, None)
            };
            let mut detail = MessageDetail {
                head: Part::slice(&head, offset, max),
                body: body_part,
                content_type: m.content_type.clone(),
                body_hash: m.body_hash.clone(),
                body_capture_truncated: m.body_truncated,
                decoded_body,
                decoding,
                trailers: std::mem::take(&mut m.trailers),
            };
            if let Some(h) = hide {
                hide::hide_message(h, self, (&head, &body), &mut detail, offset, max);
            }
            Ok(detail)
        };
        let request = detail(&mut flow.request)?;
        let response = flow.response.as_mut().map(detail).transpose()?;
        let original_request = flow.original_request.as_mut().map(detail).transpose()?;
        let original_response = flow.original_response.as_mut().map(detail).transpose()?;
        let source = reader.flow_source(flow.id.0)?;
        Ok(FlowDetail {
            flow,
            source,
            request,
            response,
            original_request,
            original_response,
        })
    }

    /// Caps on decoding bodies (search, decoded views, body rules).
    pub fn decode_limits(&self) -> oxytalon_http::DecodeLimits {
        oxytalon_proxy::ProxyConfig::default().decode
    }

    /// Decode the bodies of up to `max_flows` flows stored before decoded
    /// search existed, so `req.body~`/`resp.body~` and the full-text index
    /// see them decoded. Repeat until `remaining` is 0; safe to interrupt.
    /// Set or clear the highlight and comment of flows. Returns how many
    /// of `ids` exist.
    pub fn mark_flows(&self, actor: &Origin, ids: &[i64], mark: &FlowMark) -> Result<usize, Error> {
        self.store().mark_flows(actor, ids, mark)
    }

    pub fn reindex_flows(
        &self,
        actor: &Origin,
        max_flows: usize,
    ) -> Result<oxytalon_store::ReindexProgress, Error> {
        let max = match max_flows {
            0 => DEFAULT_REINDEX_BATCH,
            n => n.min(MAX_REINDEX_BATCH),
        };
        let progress = self.store().reindex_decoded(max)?;
        if progress.processed > 0 {
            self.store().append_audit(
                actor,
                "flows.reindex",
                &serde_json::json!({
                    "processed": progress.processed,
                    "reindexed": progress.reindexed,
                    "remaining": progress.remaining,
                }),
                "ok",
            )?;
        }
        Ok(progress)
    }

    /// Resolve and check a target without connecting.
    pub async fn check(
        &self,
        host: &str,
        port: u16,
        path: Option<&str>,
    ) -> Result<Resolution, Error> {
        self.connector.check(host, port, path).await
    }

    pub fn audit(&self, limit: u32) -> Result<Vec<AuditEntry>, Error> {
        self.store().audit_entries(limit)
    }

    pub fn verify_audit(&self) -> Result<usize, Error> {
        self.store().verify_audit()
    }

    pub fn shutting_down(&self, actor: &Origin) {
        // Normally drained already (see `drain_intercept`); never leave anything held.
        self.release_all_held("the daemon is stopping");
        self.reject_all_pending(actor, "the daemon stopped before a person decided");
        self.interrupt_jobs();
        let _ = self.stop_listeners(actor, |_| true);
        // Normally closed already (see `close_oast`); never leave it running.
        self.stop_oast();
        self.stop_all_consoles();
        self.drain_passive();
        let _ = self
            .store()
            .append_audit(actor, "engine.stop", &serde_json::json!({}), "ok");
        self.publish(actor, EventKind::ShuttingDown);
    }
}

async fn watch_system_scope(engine: Weak<Engine>, path: PathBuf) {
    let mut tick = tokio::time::interval(SYSTEM_SCOPE_POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let p = path.clone();
        let next = match tokio::task::spawn_blocking(move || load_system_scope(&p)).await {
            Ok(s) => s,
            // The read panicked: fail closed, as for an unreadable file.
            Err(e) if e.is_panic() => SystemScope::Unreadable(e.to_string()),
            // Cancelled because the runtime is shutting down: the file did
            // not change, so record nothing.
            Err(_) => return,
        };
        match engine.upgrade() {
            Some(engine) => engine.update_system_scope(next),
            None => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxytalon_model::{CapturedMessage, HttpVersion, NewFlow, Scheme};

    /// The next event but for the numbers of saved versions, which come beside
    /// the events of what was changed.
    async fn next(events: &mut tokio::sync::broadcast::Receiver<Event>) -> EventKind {
        loop {
            let kind = events.recv().await.unwrap().kind;
            if !matches!(kind, EventKind::Saved { .. }) {
                return kind;
            }
        }
    }

    #[tokio::test]
    async fn engagement_changes_live_scope_and_publishes() {
        let dir = tempfile::tempdir().unwrap();
        drop(Store::create(dir.path()).unwrap());
        let resolver = Resolver::Static(
            [(
                "www.acme.test".to_string(),
                vec!["93.184.216.34".parse().unwrap()],
            )]
            .into(),
        );
        let engine = Engine::open(
            dir.path(),
            SystemScopeSource::Fixed(SystemScope::Absent),
            resolver,
            "test",
        )
        .unwrap();
        let mut events = engine.subscribe();
        let me = Origin::User("t".into());

        assert!(
            !engine
                .check("www.acme.test", 443, None)
                .await
                .unwrap()
                .any_allowed()
        );
        assert!(engine.set_working_scope(&me, None).is_err());
        let scope: Scope = serde_json::from_str(r#"{"allow":[{"host":"*.acme.test"}]}"#).unwrap();
        engine.new_engagement(&me, "acme", scope).unwrap();
        assert!(
            engine
                .check("www.acme.test", 443, None)
                .await
                .unwrap()
                .any_allowed()
        );
        assert!(matches!(
            next(&mut events).await,
            EventKind::EngagementOpened { id: 1, .. }
        ));

        let narrow: Scope =
            serde_json::from_str(r#"{"allow":[{"host":"api.acme.test"}]}"#).unwrap();
        engine.set_working_scope(&me, Some(narrow)).unwrap();
        assert!(
            !engine
                .check("www.acme.test", 443, None)
                .await
                .unwrap()
                .any_allowed()
        );
        assert!(matches!(
            next(&mut events).await,
            EventKind::WorkingScopeChanged
        ));
        assert_eq!(engine.verify_audit().unwrap(), 4);
    }

    #[tokio::test]
    async fn one_engine_per_project() {
        let dir = tempfile::tempdir().unwrap();
        drop(Store::create(dir.path()).unwrap());
        let open = || {
            Engine::open(
                dir.path(),
                SystemScopeSource::Fixed(SystemScope::Absent),
                Resolver::System,
                "test",
            )
        };
        let first = open().unwrap();
        assert_eq!(open().err().unwrap().code, ErrorCode::Conflict);
        drop(first);
        // A worker of the first engine may hold it for a moment longer.
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match open() {
                Ok(_) => break,
                Err(e) if e.code == ErrorCode::Conflict && std::time::Instant::now() < until => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    #[tokio::test]
    async fn system_scope_file_is_watched() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        drop(Store::create(&project).unwrap());
        let file = dir.path().join("scope.json");
        let engine = Engine::open(
            &project,
            SystemScopeSource::File(file.clone()),
            Resolver::System,
            "test",
        )
        .unwrap();
        let mut events = engine.subscribe();
        assert_eq!(engine.status().unwrap().scope.system, SystemScope::Absent);
        std::fs::write(&file, "{broken").unwrap();
        let event = tokio::time::timeout(SYSTEM_SCOPE_POLL * 3, events.recv())
            .await
            .expect("change noticed")
            .unwrap();
        assert!(
            matches!(event.kind, EventKind::SystemScopeChanged { ref state } if state == "unreadable")
        );
        assert!(matches!(
            engine.status().unwrap().scope.system,
            SystemScope::Unreadable(_)
        ));
    }

    fn new_flow(host: &str, target: &str, status: Option<u16>, body: &[u8]) -> NewFlow {
        NewFlow {
            origin: Origin::Agent("recon".into()),
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
            ip: None,
            http_version: HttpVersion::Http11,
            method: "GET".into(),
            target: target.into(),
            request: CapturedMessage {
                head: format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
                body: vec![],
                body_truncated: false,
                trailers: Vec::new(),
            },
            response: status.map(|s| CapturedMessage {
                head: format!("HTTP/1.1 {s} X\r\nContent-Type: application/octet-stream\r\n\r\n")
                    .into_bytes(),
                body: body.to_vec(),
                body_truncated: true,
                trailers: Vec::new(),
            }),
            status,
            started_ms: now_ms(),
            ttfb_ms: None,
            duration_ms: None,
            tls: None,
            error: status.is_none().then(|| "refused".to_string()),
            original_request: None,
            original_response: None,
            hooks: Vec::new(),
        }
    }

    fn test_engine(dir: &Path) -> Arc<Engine> {
        drop(Store::create(dir).unwrap());
        Engine::open(
            dir,
            SystemScopeSource::Fixed(SystemScope::Absent),
            Resolver::System,
            "test",
        )
        .unwrap()
    }

    #[tokio::test]
    async fn record_publish_query_and_get() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let mut events = engine.subscribe();
        let body: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 256) as u8).collect();

        let id = engine
            .record_flow(new_flow("a.test", "/x?y=1", Some(500), &body))
            .unwrap();
        let event = events.recv().await.unwrap();
        assert_eq!(event.actor, "agent:recon");
        match event.kind {
            EventKind::FlowRecorded {
                id: eid,
                method,
                host,
                path,
                status,
                origin,
            } => {
                assert_eq!(eid, id.0);
                assert_eq!(
                    (
                        method.as_str(),
                        host.as_str(),
                        path.as_str(),
                        status,
                        origin.as_str()
                    ),
                    ("GET", "a.test", "/x", Some(500), "agent:recon")
                );
            }
            other => panic!("{other:?}"),
        }
        for i in 0..4 {
            engine
                .record_flow(new_flow("b.test", &format!("/{i}"), Some(200), b"ok"))
                .unwrap();
        }
        engine
            .record_flow(new_flow("c.test", "/", None, b""))
            .unwrap();

        // Query, newest first, paged.
        let page = engine.query_flows("host:b.test", 3, None, false).unwrap();
        let got: Vec<i64> = page.flows.iter().map(|f| f.id).collect();
        assert_eq!(got, [5, 4, 3]);
        assert_eq!(page.next_after, Some(3));
        let page = engine
            .query_flows("host:b.test", 3, page.next_after, false)
            .unwrap();
        assert_eq!(page.flows.iter().map(|f| f.id).collect::<Vec<_>>(), [2]);
        assert_eq!(page.next_after, None);
        let all = engine.query_flows("", 0, None, true).unwrap();
        assert_eq!(all.flows.len(), 6);
        assert_eq!(all.flows[0].id, 1);
        assert_eq!(
            engine
                .query_flows("status>=500 OR error~refused", 0, None, true)
                .unwrap()
                .flows
                .iter()
                .map(|f| f.id)
                .collect::<Vec<_>>(),
            [1, 6]
        );
        let e = engine.query_flows("status>=", 0, None, false).unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
        assert!(e.message.contains("position 8"), "{}", e.message);
        assert!(
            engine
                .flow_matches(&parse_query("host:a.test").unwrap(), 1)
                .unwrap()
        );
        assert!(
            !engine
                .flow_matches(&parse_query("host:a.test").unwrap(), 2)
                .unwrap()
        );

        // Get: capped by default, explicit markers, the rest by offset.
        let d = engine.get_flow(id.0, 0, 0).unwrap();
        let resp = d.response.as_ref().unwrap();
        assert_eq!(resp.body.data.len(), DEFAULT_FLOW_BYTES);
        assert!(resp.body.truncated);
        assert_eq!(resp.body.total_len, body.len() as u64);
        assert!(resp.body_capture_truncated);
        assert!(!resp.head.truncated);
        assert!(resp.head.data.starts_with(b"HTTP/1.1 500"));
        assert_eq!(
            d.request.head.data,
            b"GET /x?y=1 HTTP/1.1\r\nHost: a.test\r\n\r\n"
        );
        assert_eq!(d.request.body.total_len, 0);
        assert_eq!(d.flow.path, "/x");
        assert!(
            d.flow.request.head.is_empty(),
            "heads are moved into the parts"
        );

        let mut rebuilt = Vec::new();
        loop {
            let d = engine
                .get_flow(id.0, usize::MAX, rebuilt.len() as u64)
                .unwrap();
            let part = d.response.unwrap().body;
            assert!(part.data.len() <= MAX_FLOW_BYTES);
            rebuilt.extend_from_slice(&part.data);
            if !part.truncated {
                break;
            }
        }
        assert_eq!(rebuilt, body);
        let past = engine.get_flow(id.0, 10, 10_000_000).unwrap();
        let resp = past.response.unwrap();
        assert!(resp.body.data.is_empty() && !resp.body.truncated);
        assert_eq!(resp.body.total_len, body.len() as u64);
        let small = engine.get_flow(id.0, 4, 2).unwrap();
        assert_eq!(small.request.head.data, b"T /x");
        assert!(small.request.head.truncated);
        assert!(engine.get_flow(6, 0, 0).unwrap().response.is_none());
        assert_eq!(
            engine.get_flow(99, 0, 0).unwrap_err().code,
            ErrorCode::NotFound
        );
    }

    #[tokio::test]
    async fn queries_do_not_wait_for_the_writer() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        engine
            .record_flow(new_flow("a.test", "/", Some(200), b"x"))
            .unwrap();
        // Hold the writer's lock; reads go through their own connection.
        let _writer = engine.store();
        assert_eq!(
            engine.query_flows("", 0, None, false).unwrap().flows.len(),
            1
        );
        assert!(engine.get_flow(1, 0, 0).is_ok());
    }

    #[test]
    fn system_scope_file_states() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("scope.json");
        assert_eq!(load_system_scope(&p), SystemScope::Absent);
        std::fs::write(&p, "{not json").unwrap();
        assert!(matches!(load_system_scope(&p), SystemScope::Unreadable(_)));
        std::fs::write(&p, r#"{"allow":[{"host":"*.lab.test"}]}"#).unwrap();
        assert!(matches!(load_system_scope(&p), SystemScope::Present(_)));
    }
}
