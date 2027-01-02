//! The app's client layer. Every call to the daemon runs on a tokio runtime
//! off the UI thread; results come back as [`Msg`]s through a channel, and
//! the UI is woken to read them. Nothing here holds engine logic: each
//! method is one gRPC call (or two, for "save then send").

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_api::{Client, Keys, pb};
use tonic::Status;

use crate::state::PageRequest;

/// Largest file the desktop sends for import (the daemon's limit).
const IMPORT_MAX: u64 = 32 << 20;

/// An RPC error as shown to the user: the daemon's error code
/// (`out_of_scope`, `invalid_argument`...) or the transport's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn from_status(s: &Status) -> Self {
        let code = if s.metadata().contains_key(oxytalon_api::ERROR_CODE_KEY) {
            oxytalon_api::from_status(s).code.as_str().to_string()
        } else {
            snake(&format!("{:?}", s.code()))
        };
        ApiError {
            code,
            message: s.message().to_string(),
        }
    }

    /// An error raised by the app itself (files, launching the CLI).
    pub fn local(message: impl Into<String>) -> Self {
        ApiError {
            code: "client".into(),
            message: message.into(),
        }
    }

    /// Where a query syntax error points (`invalid query at position N: ...`).
    pub fn query_position(&self) -> Option<usize> {
        let rest = self.message.split("at position ").nth(1)?;
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().ok()
    }
}

/// A rendered extension view (or why it could not be), with the request
/// it answers and the command run before it, if any.
#[derive(Debug, Clone)]
pub struct ExtViewReply {
    /// The view's place in the app: `ext/view`, or `ext/view@flow`.
    pub key: String,
    pub request: pb::RenderExtensionViewRequest,
    pub rendered: Result<pb::RenderExtensionViewReply, ApiError>,
    pub ran: Option<pb::ExtensionCommandReply>,
}

impl From<Status> for ApiError {
    fn from(s: Status) -> Self {
        ApiError::from_status(&s)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

/// `FailedPrecondition` -> `failed_precondition`.
/// Read a Decoder transform's output from its command reply: the error if
/// it failed, else the bytes from `{"output": "<base64>"}` or
/// `{"text": "<utf-8>"}` in the command's JSON output.
fn decoder_transform_output(r: &pb::ExtensionCommandReply) -> Result<Vec<u8>, String> {
    if !r.error.is_empty() {
        return Err(r.error.clone());
    }
    let v: serde_json::Value = serde_json::from_str(&r.output)
        .map_err(|e| format!("the command's output is not JSON: {e}"))?;
    if let Some(b64) = v.get("output").and_then(|x| x.as_str()) {
        return oxytalon_codec::run(
            oxytalon_codec::Op::decode(oxytalon_codec::Codec::Base64),
            b64.as_bytes(),
        )
        .map(|o| o.bytes)
        .map_err(|e| format!("the command's \"output\" is not valid base64: {e}"));
    }
    if let Some(text) = v.get("text").and_then(|x| x.as_str()) {
        return Ok(text.as_bytes().to_vec());
    }
    Err("the command returned neither \"output\" (base64) nor \"text\"".into())
}

/// Decode a lowercase-hex string (how a non-UTF-8 payload is carried in
/// the payload-group JSON); a bad pair is skipped.
fn decode_hex(s: &str) -> Vec<u8> {
    let d = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        match (d(b[i]), d(b[i + 1])) {
            (Some(h), Some(l)) => out.push((h << 4) | l),
            _ => break,
        }
        i += 2;
    }
    out
}

fn snake(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnState {
    /// No project open.
    Idle,
    Connecting,
    /// Running `oxytalon status` to start a daemon.
    Starting,
    Connected,
    /// The daemon runs and its encrypted project waits for its key, which
    /// [`Backend::open_secret_key`] gives. [`ConnState::Connected`] follows.
    Locked(Box<pb::KeyStatus>),
    /// No daemon reachable; retrying every second.
    Disconnected(String),
    /// Starting failed (not a project, binary missing...). No retry.
    Failed(ApiError),
}

/// Where the daemon is. Every connection goes through [`Endpoint::connect`];
/// nothing else in the app dials the daemon.
///
/// The app never touches the daemon's project directory itself: everything
/// (status, CA certificate, flows) comes over the API, so a remote project
/// works like a local one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// A project directory on this machine.
    Local(PathBuf),
    /// A project on another machine, reached over ssh
    /// (`ssh://[user@]host[:port]/path`, see `oxytalon_api::remote`).
    Remote(oxytalon_api::remote::Remote),
}

impl From<oxytalon_model::Error> for ApiError {
    fn from(e: oxytalon_model::Error) -> Self {
        ApiError {
            code: e.code.as_str().to_string(),
            message: e.message,
        }
    }
}

impl Endpoint {
    /// A local project, its path made absolute when it exists.
    pub fn local(project: &Path) -> Self {
        Endpoint::Local(std::fs::canonicalize(project).unwrap_or_else(|_| project.to_path_buf()))
    }

    /// A remote project from its `ssh://` URL. The ssh client and how to
    /// use it come from `OXYTALON_SSH` and `OXYTALON_SSH_MODE` as for the
    /// CLI; `remote_bin` (else `OXYTALON_REMOTE_BIN`, else `oxytalon`) is the
    /// binary on the remote host.
    pub fn remote(url: &str, remote_bin: Option<&str>) -> Result<Self, ApiError> {
        Self::remote_from(url, remote_bin, |k| std::env::var(k).ok())
    }

    pub fn remote_from(
        url: &str,
        remote_bin: Option<&str>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ApiError> {
        let get = |k: &str| env(k).filter(|v| !v.trim().is_empty());
        let mut r =
            oxytalon_api::remote::Remote::new(oxytalon_api::remote::RemoteUrl::parse(url.trim())?);
        if let Some(ssh) = get("OXYTALON_SSH") {
            r.ssh = PathBuf::from(ssh);
        }
        if let Some(mode) = get("OXYTALON_SSH_MODE") {
            r.mode = mode.parse()?;
        }
        match remote_bin.map(str::trim).filter(|b| !b.is_empty()) {
            Some(b) => r.remote_bin = b.to_string(),
            None => {
                if let Some(b) = get("OXYTALON_REMOTE_BIN") {
                    r.remote_bin = b;
                }
            }
        }
        Ok(Endpoint::Remote(r))
    }

    pub async fn connect(&self, keys: Keys) -> Result<Client, ApiError> {
        match self {
            Endpoint::Local(p) => oxytalon_api::connect_with(p, keys)
                .await
                .map_err(ApiError::from),
            Endpoint::Remote(r) => oxytalon_api::connect_remote(r, keys)
                .await
                .map_err(ApiError::from),
        }
    }

    /// Whether the app may start a daemon for this endpoint: a local one
    /// by running the CLI here, a remote one by running it over ssh. Not at
    /// a person's entrance: the project is another account's.
    pub fn can_start(&self) -> bool {
        self.entrance().is_none()
    }

    /// The person's entrance this is, on another machine.
    pub fn entrance(&self) -> Option<&str> {
        self.remote_project().and_then(|r| r.url.entrance())
    }

    /// The project directory, for a local endpoint (to run the CLI there).
    pub fn local_project(&self) -> Option<&Path> {
        match self {
            Endpoint::Local(p) => Some(p),
            Endpoint::Remote(_) => None,
        }
    }

    /// The remote project, for a remote endpoint.
    pub fn remote_project(&self) -> Option<&oxytalon_api::remote::Remote> {
        match self {
            Endpoint::Local(_) => None,
            Endpoint::Remote(r) => Some(r),
        }
    }

    pub fn label(&self) -> String {
        match self {
            Endpoint::Local(p) => p.display().to_string(),
            Endpoint::Remote(r) => r.url.to_string(),
        }
    }
}

/// A change of who may use the project ([`Backend::change_account`]).
#[derive(Debug, Clone)]
pub enum AccountCall {
    Allow {
        account: String,
        /// Empty: the account's.
        name: String,
        /// `agent`, or a person's: `viewer`, `tester`, `lead`.
        role: String,
        /// For an agent: the name of who it works for; empty leaves it as it
        /// is.
        person: String,
    },
    Remove(String),
    Hosts {
        account: String,
        add: Vec<String>,
        remove: Vec<String>,
        /// Bytes a day; 0 takes a limit off.
        limits: std::collections::HashMap<String, u64>,
    },
}

/// What a scope check is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckFor {
    /// The Project view's "Check a URL" field.
    Url,
    /// A host in History or the site map (colouring and scope actions).
    Host,
}

/// A `CheckScope` result with what was asked.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeCheck {
    pub purpose: CheckFor,
    pub host: String,
    pub port: u16,
    pub path: Option<String>,
    pub result: Result<pb::CheckScopeReply, ApiError>,
}

/// Which site map level a reply is for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SiteMapKey {
    /// Bumped when the filter changes; older replies are dropped.
    pub generation: u64,
    /// `None` for the host list.
    pub host: Option<String>,
    pub under: String,
    pub after: Option<String>,
}

/// Which view asked for a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowPurpose {
    Detail,
    ReplayResponse,
    /// The flow of a fuzz or race result.
    JobResult,
    /// A flow sent to the Auth workbench (prefill the redirect scan).
    Auth,
    /// A flow whose URL the GraphQL scan dialog is opened on.
    GraphqlScan,
    /// A flow whose URL the DOM scan dialog is opened on.
    DomScan,
}

/// Which Auth workbench compute a [`Reply::Auth`] answers, so the view can
/// file the JSON under the right tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    InspectToken,
    MintToken,
    Oauth,
    Pkce,
    SamlInspect,
    SamlVerify,
    SamlReplay,
    Redirect,
}

/// Which API workbench call a [`Reply::Api`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKind {
    /// `ListApis`.
    List,
    /// `GetApi` with the whole model (the Schema tab).
    Get,
    /// `ApiCoverage`.
    Coverage,
    /// `ApiUnmatched`.
    Unmatched,
    /// `ApiRematch`.
    Rematch,
    /// `GetApiAuthzPolicy`: the expected policy with each operation's
    /// expected cell per identity.
    AuthzPolicy,
    /// `SetApiAuthzPolicy` (a `null` policy clears it).
    AuthzPolicySet,
    /// `StartApiAuthz`: the job as JSON (state `preview` for a dry run).
    AuthzStart,
    /// `ApiAuthzMatrix`: a finished or running job's cells.
    AuthzMatrix,
    /// `ApiFlow`: what one flow was matched to.
    Flow,
    /// `ApiCoverage` for the GraphQL tab (unfiltered, kept apart from the
    /// Operations tab's).
    GraphqlCoverage,
    /// `DeleteApi`.
    Delete,
}

/// Which findings read or change [`Backend::findings_json`] makes (the
/// JSON RPCs of the verification engine).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingsCall {
    /// `GetFindingProof`: how to reproduce a finding by hand.
    Proof,
    /// `GetSuppressRules`.
    SuppressGet,
    /// `SetSuppressRules`: replaces the rules and applies them.
    SuppressSet,
    /// `TestSuppressRules`: what each rule would match, nothing saved.
    SuppressTest,
    /// `SuggestSuppressRule`: a "suppress similar" rule for one finding.
    SuppressSuggest,
}

/// Which gRPC read [`Backend::grpc_json`] makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcCall {
    /// `GrpcDecode`: a stored flow's messages, or a body given inline.
    Decode,
    /// `GrpcSchemas`: the stored models, one model's services and
    /// messages, or an example message.
    Schemas,
}

/// A global-search call (polled by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchCall {
    /// `GlobalSearch`: one step of a search.
    Find,
    /// `ExportSearch`: a search as a CSV file's text.
    Export,
    /// `SearchHistory`.
    History,
    /// `ClearSearchHistory`.
    ClearHistory,
    /// `ListSavedSearches`.
    Saved,
    /// `SaveSearch`.
    Save,
    /// `DeleteSavedSearch`.
    Delete,
    /// `ListSearchAlerts`.
    Alerts,
    /// `ResolveSearchAlerts`: mark as seen, or delete.
    ResolveAlerts,
}

/// Whose call stack [`Backend::request_code`] shows the code of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeOf {
    Flow(i64),
    /// A lead of the live DOM.
    Lead(i64),
}

/// A marketplace call (polled by the caller). Only `AddRegistry`,
/// `Refresh`, `Review` and `Install` make the daemon contact a registry, and
/// `CheckDaily` lets it do so once a day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarketCall {
    /// `SearchMarketplace`: from the stored indexes.
    Search,
    /// `GetMarketplaceExtension`.
    Get,
    /// `AddExtensionRegistry`; without a key it only shows the key.
    AddRegistry,
    /// `RemoveExtensionRegistry`.
    RemoveRegistry,
    /// `RefreshExtensionRegistries`.
    Refresh,
    /// `ReviewMarketInstall`: stores nothing.
    Review,
    /// `MarketInstall`: exactly what a review showed.
    Install,
    /// `GetExtensionUpdates`: from the stored indexes.
    Updates,
    /// `SetExtensionUpdateCheck`: the daemon's daily check on or off.
    CheckDaily,
    /// `AllowWithdrawnExtension`.
    AllowWithdrawn,
    /// `GetExtensionSettings`.
    Settings,
    /// `SetExtensionSettings`.
    SetSettings,
}

/// A call of the Logger's request table (polled by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoggerCall {
    /// `LoggerTable`.
    Table,
    /// `LoggerExport`.
    Export,
    /// `GetLoggerViews`.
    Views,
    /// `SetLoggerView`.
    SetView,
    /// `ListSends`.
    Sends,
}

/// A call of the notebook and Replay's collections (polled by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotesCall {
    /// `ListNotes`.
    List,
    /// `GetNote`.
    Get,
    /// `SaveNote`.
    Save,
    /// `DeleteNote`.
    Delete,
    /// `MoveReplaySessions`.
    Move,
}

/// A message-panes call (polled by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanesCall {
    /// `GetMessagePanes`.
    Get,
    /// `SetMessagePanes`.
    Set,
    /// `RunMessagePanes`.
    Run,
}

/// An external-tools call (polled by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipesCall {
    /// `GetPipes`.
    Get,
    /// `SetPipes`.
    Set,
    /// `RunPipe`.
    Run,
}

/// Which Components (vuln) call a [`Reply::Vuln`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VulnKind {
    /// `ListComponents`, a first page.
    Components,
    /// `ListComponents`, a further page (`after` was given).
    MoreComponents,
    /// `GetComponent`.
    Component,
    /// `LookupVulnerabilities`.
    Lookup,
    /// `StartVulnConfirm` with `dry_run`: the plan (job state "preview").
    ConfirmPreview,
    /// `StartVulnConfirm`: the started confirm job.
    Confirm,
}

/// Which JS Miner read a [`Reply::Js`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsKind {
    /// `ListJsAssets`.
    Assets,
    /// `GetJsAsset`.
    Asset,
    /// `ListJsItems`, a first page.
    Items,
    /// `ListJsItems`, a further page (`after` was given).
    MoreItems,
    /// `AnalyzeJs`.
    Analyze,
}

/// Which DOM-scan read a [`Reply::Dom`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomKind {
    /// `DomShapes` — the scan's page structures, grouped.
    Shapes,
    /// `DomSnapshots` — page snapshots, newest first (one structure when asked).
    Snapshots,
    /// `DomSnapshot` — one snapshot with its tag-structure tree.
    Snapshot,
}

/// What to put on the clipboard for flows (`Backend::flow_copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyAs {
    /// A bash curl command that sends the request again.
    Curl,
    /// A Python `requests` script.
    Python,
    /// A PowerShell `Invoke-WebRequest` command.
    PowerShell,
    /// The raw request or response, as text.
    Request,
    Response,
}

impl CopyAs {
    pub fn label(self) -> &'static str {
        match self {
            CopyAs::Curl => "a curl command",
            CopyAs::Python => "Python requests",
            CopyAs::PowerShell => "PowerShell",
            CopyAs::Request => "the raw request",
            CopyAs::Response => "the raw response",
        }
    }
}

/// Most flows one copy reads.
pub const MAX_COPY_FLOWS: usize = 50;

/// Jobs per `ListJobs` page: the newest page is kept live, older pages are
/// loaded on demand, so every job can be reached.
pub const JOBS_PAGE: u32 = 200;

/// A flow with its heads and bodies whole, as captured.
#[derive(Debug, Clone, Default)]
pub struct WholeFlow {
    pub flow: pb::Flow,
    pub request: (Vec<u8>, Vec<u8>),
    /// The request body with chunked framing undone, when that is all
    /// decoding undid (curl sends the body itself).
    pub request_dechunked: Option<Vec<u8>>,
    pub response: Option<(Vec<u8>, Vec<u8>)>,
    /// What was hidden, unless the credentials were asked for.
    pub hidden: Option<pb::HiddenCredentials>,
}

/// Most bytes [`whole_flow`] reads.
const WHOLE_FLOW_MAX: u64 = 64 << 20;

/// Read a flow whole, in 512 KiB slices.
async fn whole_flow(
    c: &mut Client,
    id: i64,
    decoded: bool,
    credentials: bool,
) -> Result<WholeFlow, ApiError> {
    const CHUNK: u64 = 512 << 10;
    let mut w = WholeFlow::default();
    let mut dechunked = Vec::new();
    let mut resp: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut offset = 0u64;
    loop {
        let f = c
            .get_flow(pb::GetFlowRequest {
                id,
                max_bytes: CHUNK as u32,
                offset,
                decoded,
                hide_credentials: !credentials,
            })
            .await?
            .into_inner();
        if offset == 0 {
            w.hidden = f.hidden;
        }
        let f = f
            .flow
            .ok_or_else(|| ApiError::local("GetFlow returned no flow"))?;
        let mut more = false;
        let mut take = |p: Option<&pb::Part>, buf: &mut Vec<u8>| {
            if let Some(p) = p {
                buf.extend_from_slice(&p.data);
                more |= p.total_len > offset + CHUNK;
            }
        };
        take(
            f.request.as_ref().and_then(|m| m.head.as_ref()),
            &mut w.request.0,
        );
        take(
            f.request.as_ref().and_then(|m| m.body.as_ref()),
            &mut w.request.1,
        );
        take(
            f.request.as_ref().and_then(|m| m.decoded_body.as_ref()),
            &mut dechunked,
        );
        if let Some(m) = &f.response {
            let r = resp.get_or_insert_with(Default::default);
            take(m.head.as_ref(), &mut r.0);
            take(m.body.as_ref(), &mut r.1);
        }
        if offset == 0 {
            w.flow = f;
        }
        offset += CHUNK;
        if !more {
            break;
        }
        if offset >= WHOLE_FLOW_MAX {
            return Err(ApiError::local(format!(
                "flow {id} is larger than {} MiB",
                WHOLE_FLOW_MAX >> 20
            )));
        }
    }
    let only_chunked = w
        .flow
        .request
        .as_ref()
        .and_then(|m| m.decoding.as_ref())
        .is_some_and(|d| d.undone == ["chunked"]);
    w.request_dechunked = only_chunked.then_some(dechunked);
    w.response = resp;
    Ok(w)
}

/// A base request for the Fuzzer, loaded from a replay session or a flow.
#[derive(Debug, Clone, Default)]
pub struct FuzzBase {
    pub label: String,
    /// `scheme://host:port`.
    pub url: String,
    pub sni: Option<String>,
    pub http_version: String,
    pub request: Vec<u8>,
}

/// Which results page a `ListJobResults` reply answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultsRequest {
    pub generation: u64,
    pub job: i64,
    pub offset: u64,
}

/// The result of one of the synchronous access scans, as the matrix rows the
/// Access dialog shows.
#[derive(Debug, Clone)]
pub struct AccessReport {
    pub findings: u64,
    pub columns: Vec<String>,
    pub rows: Vec<AccessRow>,
}

/// One row of the access matrix: what was replayed, and each identity's
/// verdict.
#[derive(Debug, Clone)]
pub struct AccessRow {
    pub label: String,
    pub cells: Vec<Option<AccessCell>>,
}

/// One verdict cell.
#[derive(Debug, Clone)]
pub struct AccessCell {
    pub verdict: String,
    pub similarity: f64,
    pub test_status: u32,
    /// The recorded replay, when there is one.
    pub test_flow: Option<i64>,
}

/// The verdict strings the proto carries.
fn verdict_str(v: &str) -> &'static str {
    match v {
        "same_resource" => "same resource",
        "enforced" => "enforced",
        "different" => "different",
        "baseline_not_protected" => "baseline not protected",
        "test_error" => "error",
        _ => "unknown",
    }
}

/// Matrix for the identity-replay scan: flows x profiles.
fn access_matrix_identity(r: &pb::AccessScanReply) -> AccessReport {
    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<AccessRow> = Vec::new();
    for c in &r.comparisons {
        let idx = match columns.iter().position(|col| col == &c.profile) {
            Some(idx) => idx,
            None => {
                columns.push(c.profile.clone());
                columns.len() - 1
            }
        };
        let label = format!("flow #{}", c.flow_id);
        let row = match rows.iter_mut().find(|row| row.label == label) {
            Some(row) => row,
            None => {
                rows.push(AccessRow {
                    label,
                    cells: Vec::new(),
                });
                rows.last_mut().unwrap()
            }
        };
        while row.cells.len() <= idx {
            row.cells.push(None);
        }
        row.cells[idx] = Some(AccessCell {
            verdict: verdict_str(&c.verdict).to_string(),
            similarity: c.similarity,
            test_status: c.test_status,
            test_flow: c.test_flow_id,
        });
    }
    AccessReport {
        findings: r.findings,
        columns,
        rows,
    }
}

/// Matrix for the horizontal scan: one row per swapped slot, one column per
/// identity.
fn access_matrix_horizontal(r: &pb::HorizontalScanReply) -> AccessReport {
    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<AccessRow> = Vec::new();
    for c in &r.comparisons {
        let idx = match columns.iter().position(|col| col == &c.profile) {
            Some(idx) => idx,
            None => {
                columns.push(c.profile.clone());
                columns.len() - 1
            }
        };
        let label = format!("flow #{} · {} ({} -> {})", c.flow_id, c.slot, c.was, c.with);
        let row = match rows.iter_mut().find(|row| row.label == label) {
            Some(row) => row,
            None => {
                rows.push(AccessRow {
                    label,
                    cells: Vec::new(),
                });
                rows.last_mut().unwrap()
            }
        };
        while row.cells.len() <= idx {
            row.cells.push(None);
        }
        row.cells[idx] = Some(AccessCell {
            verdict: verdict_str(&c.verdict).to_string(),
            similarity: c.similarity,
            test_status: c.test_status,
            test_flow: c.test_flow_id,
        });
    }
    AccessReport {
        findings: r.findings,
        columns,
        rows,
    }
}

/// Matrix for the vertical scan: one row per flow, one column per identity
/// and method.
fn access_matrix_vertical(r: &pb::VerticalScanReply) -> AccessReport {
    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<AccessRow> = Vec::new();
    for c in &r.comparisons {
        let col = if c.method == "route" {
            format!("{} · route", c.profile)
        } else {
            format!("{} · {}", c.profile, c.method)
        };
        let idx = match columns.iter().position(|x| x == &col) {
            Some(idx) => idx,
            None => {
                columns.push(col);
                columns.len() - 1
            }
        };
        let label = format!("flow #{}", c.flow_id);
        let row = match rows.iter_mut().find(|row| row.label == label) {
            Some(row) => row,
            None => {
                rows.push(AccessRow {
                    label,
                    cells: Vec::new(),
                });
                rows.last_mut().unwrap()
            }
        };
        while row.cells.len() <= idx {
            row.cells.push(None);
        }
        row.cells[idx] = Some(AccessCell {
            verdict: verdict_str(&c.verdict).to_string(),
            similarity: c.similarity,
            test_status: c.test_status,
            test_flow: c.test_flow_id,
        });
    }
    AccessReport {
        findings: r.findings,
        columns,
        rows,
    }
}

/// Which extension cell a [`Reply::ExtCell`] carries: a History column
/// (with a flow) or a status item (without one). Also the cache key the
/// History and status bar key their filled text on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtCellKey {
    pub ext: String,
    pub name: String,
    /// The flow a History column is filled for; `None` for a status item.
    pub flow: Option<i64>,
}

/// A reply from the daemon.
#[derive(Debug, Clone)]
pub enum Reply {
    Status(Box<pb::StatusReply>),
    Lock(pb::LockState),
    Proxy(pb::ProxyStatusReply),
    Page(PageRequest, pb::QueryFlowsReply),
    /// A `QueryFlows` error, with the request (a filter syntax error
    /// belongs to the history generation that asked).
    PageError(PageRequest, ApiError),
    /// `oxytalon init` succeeded in this directory.
    Initialised(PathBuf),
    /// The project could not be opened because the server of this one runs on
    /// this computer, which has one server at a time.
    OtherServer(PathBuf),
    /// That server was stopped, so that the endpoint can be opened.
    OtherStopped(Endpoint),
    /// `oxytalon init` succeeded on the remote host.
    RemoteInitialised(Endpoint),
    Flow(FlowPurpose, Box<pb::Flow>),
    Intercept(pb::InterceptSettings),
    InterceptList(Vec<pb::InterceptedItem>),
    InterceptItem(pb::InterceptedItem),
    /// Forward or drop succeeded.
    Released(pb::InterceptedItem, &'static str),
    /// HTTP match-and-replace rules, in order.
    Rules(Vec<pb::MatchReplaceRule>),
    /// Match-and-replace presets (starter rules).
    RulePresets(Vec<pb::MatchReplacePreset>),
    /// WebSocket match-and-replace rules, in order.
    WsRules(Vec<pb::WsMatchReplaceRule>),
    /// A rule change succeeded; the pane refreshes its list.
    RuleDone(&'static str),
    ReplaySessions(Vec<pb::ReplaySession>),
    ReplaySession(Box<pb::GetReplaySessionReply>),
    ReplayCreated(pb::ReplaySession),
    /// A session made from pasted text, with what the paste could not carry.
    ReplayPasted(pb::ReplaySession, Vec<String>),
    /// Held messages released together: how many, how many were gone
    /// already, and whether they were dropped.
    ReleasedMany(usize, usize, bool),
    ReplaySaved(pb::ReplaySession),
    ReplayDeleted(i64),
    /// The closed sessions that can be opened again.
    ReplayClosed(Vec<pb::ReplaySession>),
    ReplaySent(Box<pb::SendReplayReply>),
    /// A session's request options changed (the session as it is now).
    ReplayOptions(pb::ReplaySession),
    /// A session's own note is saved.
    ReplayNote(pb::ReplaySession),
    /// The project's default replay options; `true` when they were just changed.
    ReplayDefaults(pb::ReplaySettings, bool),
    Diff(pb::DiffFlowsReply),
    FindingsDiff(Box<pb::FindingsDiffReply>),
    Info(String),
    /// All approvals the daemon keeps, newest first (no bytes).
    Approvals(Vec<pb::Approval>),
    /// One approval with its exact bytes.
    Approval(Box<pb::Approval>),
    /// Approve or reject succeeded; the approval as decided.
    Decided(Box<pb::Approval>),
    AgentPolicy(pb::AgentPolicy),
    /// What agents did: their flows (newest first), the audit tail and every
    /// call they made (timeline entries, newest first).
    AgentFeed(
        Vec<pb::FlowSummary>,
        Vec<pb::AuditEntry>,
        Vec<serde_json::Value>,
    ),
    /// Findings matching the view's filter, and the project's counts.
    Findings(pb::ListFindingsReply),
    /// Every finding, for the Dashboard's "new findings today" card (kept
    /// apart from the Findings view's filtered list).
    DashFindings(Box<pb::ListFindingsReply>),
    /// The payload library for the "Insert payload" menu and the Intruder
    /// payload sets (built-in groups and loaded extensions' groups).
    PayloadLibrary(Box<crate::editor::PayloadLibrary>),
    /// One finding with its occurrences.
    Finding(Box<pb::GetFindingReply>),
    /// A status change succeeded.
    FindingUpdated(Box<pb::Finding>),
    PassiveStatus(pb::PassiveScanStatusReply),
    /// A base request for the Fuzzer.
    FuzzBase(Box<FuzzBase>),
    /// A fuzz or race job was started, or previewed (state "preview").
    JobStarted(Box<pb::Job>),
    /// A template scan's plan (dry run, state "preview") or the started scan.
    TemplateScan(Box<pb::Job>),
    /// An active scan's plan (dry run, state "preview") or the started scan.
    ActiveScan(Box<pb::Job>),
    /// The active-scan rules and the default policy.
    ActiveRules(Vec<pb::ActiveRuleInfo>, Box<pb::ActivePolicy>),
    /// A smuggle scan's plan (dry run, state "preview") or the started scan.
    SmuggleScan(Box<pb::Job>),
    /// The request-smuggling detection techniques.
    SmuggleTechniques(Vec<pb::SmuggleTechniqueInfo>),
    /// An upload scan's plan (dry run, state "preview") or the started scan.
    UploadScan(Box<pb::Job>),
    /// The file-upload scanner's techniques.
    UploadTechniques(Vec<pb::UploadTechniqueInfo>),
    /// A DOM scan's plan (dry run, state "preview") or the started scan.
    DomScan(Box<pb::Job>),
    /// A DOM-scan read (shapes, snapshots or one snapshot).
    Dom(DomKind, Box<serde_json::Value>),
    /// The transform tag catalogue.
    TransformTags(Vec<pb::TransformTagInfo>),
    /// A transform preview, for the run numbered `seq` (a later run wins).
    TransformExpanded(u64, Box<pb::ExpandTransformReply>),
    /// A synchronous access scan finished (identity replay, horizontal IDOR
    /// or vertical checks).
    AccessScan(Box<AccessReport>),
    /// The newest [`JOBS_PAGE`] jobs of every kind.
    Jobs(Vec<pb::Job>),
    /// A page of older jobs ([`Backend::list_older_jobs`]).
    OlderJobs(Vec<pb::Job>),
    /// `DeleteJobs`: what was removed and the live jobs left.
    JobsDeleted(pb::DeleteJobsReply),
    Job(Box<pb::Job>),
    JobResults(ResultsRequest, pb::ListJobResultsReply),
    /// Session profiles, oldest first.
    Sessions(Vec<pb::SessionProfile>),
    /// A profile was created or changed (by this client).
    SessionSaved(Box<pb::SessionProfile>),
    /// A profile was deleted.
    SessionDeleted(String),
    /// A macro ran ("Test macro").
    MacroRun(Box<pb::RunSessionMacroReply>),
    CheckRun(Box<pb::RunSessionCheckReply>),
    /// `OpenInBrowser`, with the `link_only` that was asked.
    OpenInBrowser(Box<serde_json::Value>),
    /// A managed browser was launched.
    BrowserOpened(Box<oxytalon_browser::Launched>),
    /// A `CheckScope` answer (or why there is none), for its purpose.
    ScopeChecked(Box<ScopeCheck>),
    /// `SetWorkingScope` succeeded with this scope (`None`: cleared).
    WorkingScopeSet(Option<pb::Scope>),
    EngagementOpened(pb::Engagement),
    /// One `SiteMap` page for the request it answers.
    SiteMap(SiteMapKey, Box<Result<pb::SiteMapReply, ApiError>>),
    /// WebSocket connections, newest first.
    WsConnections(Vec<pb::WsConnection>),
    /// Messages of one connection (by handshake flow id), after a sequence number.
    WsMessages(i64, Vec<pb::WsMessage>),
    /// A WebSocket replay finished: the new connection.
    WsReplayed(pb::ReplayWebSocketReply),
    /// API imports, newest first.
    Imports(Vec<pb::ImportSummary>),
    /// One import with its requests.
    Import(Box<pb::GetImportReply>),
    /// An import ran (or was previewed, with `dry_run`).
    Imported(Box<pb::ImportApiReply>),
    /// A crawl's plan (dry run, state "preview") or the started crawl.
    CrawlStarted(Box<pb::Job>),
    /// Crawl jobs, newest first.
    CrawlJobs(Vec<pb::Job>),
    /// One crawl job (after a poll or a pause, resume or cancel).
    CrawlJob(Box<pb::Job>),
    /// The pages one crawl fetched (job id, results in order).
    CrawlPages(i64, pb::ListJobResultsReply),
    /// The browser crawler's do-not-click list (and the built-in one).
    BrowserCrawlSettings(pb::BrowserCrawlSettings),
    /// A discovery's plan (dry run, state "preview") or the started one.
    DiscoverStarted(Box<pb::Job>),
    /// Content discovery jobs, newest first.
    DiscoverJobs(Vec<pb::Job>),
    /// One discovery job (after a poll or a pause, resume or cancel).
    DiscoverJob(Box<pb::Job>),
    /// What one discovery found (job id, hits in order).
    DiscoverHits(i64, pb::ListJobResultsReply),
    /// Where the daemon found SecLists (GetWordlistSettings).
    Wordlists(Box<pb::WordlistSettings>),
    /// A mining job's plan (dry run, state "preview") or the started job.
    MineScan(Box<pb::Job>),
    /// The attack-surface inventory: the hidden inputs Param Miner found.
    MinerInputs(Vec<pb::MinerInput>),
    /// The automatic miner's status and its endpoint queue.
    MinerQueue(Box<pb::MinerAutoStatus>, Vec<pb::MinerEndpoint>),
    /// The automatic miner's settings changed (its status now).
    MinerAutoSet(Box<pb::MinerAutoStatus>),
    /// The waiting endpoints were forgotten (how many).
    MinerQueueCleared(u64),
    /// The interception rules (read or just saved).
    InterceptRules(Box<pb::InterceptRulesReply>),
    /// The project CA (read; `true` when it was just imported or
    /// regenerated, so managed browsers need a relaunch).
    CaInfo(Box<pb::CaInfo>, bool),
    /// The proxy listener table and what runs.
    ProxyListeners(pb::ProxyListeners),
    ResourcePools(pb::ResourcePools),
    /// History logging settings (read or just saved).
    ProxyLogging(Box<pb::ProxyLogging>),
    /// Response modification settings (read or just saved).
    ResponseMods(pb::ResponseMods),
    /// HTTP version and connection settings (read or just saved).
    ProxyConnection(pb::ProxyConnection),
    PwnFox(pb::PwnFox),
    /// Collaborator Everywhere settings (read or just saved).
    CollabEverywhere(pb::CollabEverywhere),
    /// The user's defaults for new projects (read, saved or cleared).
    ProjectDefaults(pb::ProjectDefaults),
    /// The Highlighter's rules (read or just saved).
    HighlightRules(Box<pb::HighlightRulesReply>),
    /// What rules found in one flow, without saving them.
    HighlightTest(Box<pb::TestHighlightRulesReply>),
    /// Extracted values: of one flow (its id), or the Highlighter view's
    /// list (`None`).
    Extracts(Option<i64>, Vec<pb::ExtractValue>),
    /// The rules ran over the stored flows again (flows done, new findings).
    HighlightApplied(u64, u64),
    /// A capture's plan (dry run, state "preview") or the started capture.
    SeqStarted(Box<pb::Job>),
    /// Sequencer captures, newest first.
    SeqJobs(Vec<pb::Job>),
    /// One capture (after a poll or a pause, resume or cancel).
    SeqJob(Box<pb::Job>),
    /// The tokens a capture collected so far (job id, in order).
    SeqTokens(i64, Vec<String>),
    /// An analysis: of a capture (its id) or of pasted tokens (`None`).
    SeqAnalysis(Option<i64>, Box<oxytalon_sequencer::Analysis>),
    /// A flow to capture from: its id, target, and the cookies its
    /// response sets (to pick the token from).
    SeqFlow(i64, String, Vec<String>),
    /// A fuzz or race job's responses grouped by kind (job id, JobClusters).
    FuzzClusters(i64, Box<serde_json::Value>),
    /// A comparison report (Comparer).
    Compared(Box<oxytalon_compare::Report>),
    /// A flow's `GET https://host:443/path → 200`, for the Comparer's list.
    CompareFlowLabel(i64, String),
    /// OAST settings and session state (Collaborator).
    OastStatus(Box<pb::OastStatusReply>),
    /// OAST was configured.
    OastConfigured(pb::OastSettings),
    /// A payload was minted (OastPayloadView as JSON).
    OastMinted(Box<serde_json::Value>),
    /// Payloads, newest first.
    OastPayloads(Vec<serde_json::Value>),
    /// Callbacks, oldest first: after the id asked for, or the newest.
    OastInteractions(Option<i64>, Vec<serde_json::Value>),
    /// A Logger timeline page (request number, TimelinePage as JSON).
    LogPage(u64, Box<serde_json::Value>),
    /// A Logger trace (request number, FlowTrace or FindingTrace as JSON).
    LogTrace(u64, Box<serde_json::Value>),
    /// The daemon's modules (GetModules).
    Modules(Vec<pb::ModuleInfo>),
    /// The project's loadable list (after a read or a change).
    ModuleLoadable(pb::ModuleLoadable),
    /// The project's network settings (after a read or a change).
    Network(pb::NetworkSettings),
    /// The project's extensions (after a read or any change).
    Extensions(Vec<pb::ExtensionInfo>),
    /// A command run's result.
    ExtensionCommand(pb::ExtensionCommandReply),
    /// A context action's command run (shown in a modal).
    ExtAction(pb::ExtensionCommandReply),
    /// A Decoder transform step's result: its run seq and the output bytes
    /// (or an error), for `DecoderUi::on_transform`.
    DecoderTransform(u64, Result<Vec<u8>, String>),
    /// A filled extension cell: which cell (History column or status item)
    /// and its text, or the error that filling it reported.
    ExtCell(ExtCellKey, Result<String, String>),
    /// An extension's newest log lines.
    ExtensionLog(String, Vec<pb::ExtensionLogLine>),
    /// An extension view rendered (after a button's command, when one ran).
    ExtView(Box<ExtViewReply>),
    /// The extension message views that apply to a flow.
    ExtFlowViews(i64, Vec<pb::FlowExtensionView>),
    ExtFindingViews(i64, Vec<pb::FlowExtensionView>),
    /// A workflow call's JSON reply (Workflows view).
    Workflow(WorkflowReply),
    /// An Auth workbench compute's JSON reply, for the tab that asked.
    Auth(AuthKind, Box<serde_json::Value>),
    /// The redirect-URI scan's plan (dry run, state "preview") or the
    /// started `oauth_redirect` job.
    AuthRedirectScan(Box<pb::Job>),
    /// An API workbench call's JSON reply.
    Api(ApiKind, Box<serde_json::Value>),
    /// The undocumented-endpoint probe's plan (dry run, state "preview")
    /// or the started `api_undocumented` job.
    ApiUndocumented(Box<pb::Job>),
    /// The GraphQL scan's plan (dry run, state "preview") or the started
    /// `graphql_scan` job.
    GraphqlScan(Box<pb::Job>),
    /// A Components (vuln) read's JSON reply, or a confirm job's JSON.
    Vuln(VulnKind, Box<serde_json::Value>),
    /// A JS Miner read's JSON reply.
    Js(JsKind, Box<serde_json::Value>),
    /// The source-map fetch's plan (dry run, state "preview") or the
    /// started `js_map_fetch` job.
    JsMapFetch(Box<pb::Job>),
    /// The same for the `js_chunk_fetch` job.
    JsChunkFetch(Box<pb::Job>),
    /// Organizer items (request number, OrganizerItem list as JSON).
    OrgList(u64, Vec<serde_json::Value>),
    /// Organizer collections, tags and linked values (OrganizerOverview).
    OrgOverview(Box<serde_json::Value>),
    /// One Organizer item with its note log (OrganizerItemDetail).
    OrgItem(Box<serde_json::Value>),
    /// An item was saved (OrganizerSaved) or changed (OrganizerItem), or a
    /// collection or item changed or was deleted: what to say about it.
    OrgChanged(String),
    /// An item was saved from another view (OrganizerSaved).
    OrgSaved(Box<serde_json::Value>),
    /// Flows were highlighted or commented (ids, highlight, comment as
    /// asked: `None` unchanged, empty cleared).
    FlowsMarked(Vec<i64>, Option<String>, Option<String>),
    /// Text for the clipboard, and what to say about it.
    Copy(String, String),
    /// A managed browser exited (process id, how it ended or why waiting failed).
    BrowserClosed(u32, Result<oxytalon_browser::Exited, ApiError>),
}

/// What a workflow call returned, as the daemon's JSON.
#[derive(Debug, Clone)]
pub enum WorkflowReply {
    /// Saved workflows (StoredWorkflow list).
    List(Vec<serde_json::Value>),
    /// A definition checked: `{"ok":true,"sends":..}`.
    Checked(Box<serde_json::Value>),
    /// A workflow was saved (StoredWorkflow).
    Saved(Box<serde_json::Value>),
    /// A workflow was deleted (its name).
    Deleted(String),
    /// A run finished (WorkflowRun).
    Ran(Box<serde_json::Value>),
    /// The right-click menu catalogue (MenuEntry list).
    Menu(Vec<serde_json::Value>),
    /// The built-in starter workflows (BuiltinWorkflow list).
    Builtins(Vec<serde_json::Value>),
    /// The typed-port catalogue and type lattice (`{"ops","types"}`), for
    /// the graph editor's data ports.
    Ports(Box<serde_json::Value>),
    /// A built-in was copied into the project (StoredWorkflow).
    Copied(Box<serde_json::Value>),
    /// The passive workflows (PassiveHook list), after a read or a change.
    Hooks(Vec<serde_json::Value>),
    /// Whether workflow shell steps may run, after a read or a change.
    Shell(bool),
    /// A debug session's state (after a start, a command or a poll).
    Debug(Box<serde_json::Value>),
    /// The background triggers with their stats (`{"triggers": [...]}`),
    /// after a read or a change.
    Triggers(Box<serde_json::Value>),
}

/// A Stepper view call ([`Backend::stepper`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepperCall {
    /// The saved workflows (StoredWorkflow list).
    List,
    /// Save a definition.
    Save,
    /// Delete `{"name"}`.
    Delete,
    /// Run a WorkflowRunSpec and wait for its WorkflowRun.
    Run,
    /// Build a chain from `{"flows", "name"}`.
    FromFlows,
    /// How to read `{"flow", "value"}`.
    Reading,
}

/// A workflow debug call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugCall {
    Start,
    Control,
    State,
}

impl DebugCall {
    /// The RPC name, as errors name it.
    pub fn op(self) -> &'static str {
        match self {
            DebugCall::Start => "WorkflowDebugStart",
            DebugCall::Control => "WorkflowDebugControl",
            DebugCall::State => "WorkflowDebugState",
        }
    }
}

/// The RPC name of an API workbench call (as errors name it).
pub fn api_op(kind: ApiKind) -> &'static str {
    match kind {
        ApiKind::List => "ListApis",
        ApiKind::Get => "GetApi",
        ApiKind::Coverage | ApiKind::GraphqlCoverage => "ApiCoverage",
        ApiKind::Unmatched => "ApiUnmatched",
        ApiKind::Rematch => "ApiRematch",
        ApiKind::Flow => "ApiFlow",
        ApiKind::Delete => "DeleteApi",
        ApiKind::AuthzPolicy => "GetApiAuthzPolicy",
        ApiKind::AuthzPolicySet => "SetApiAuthzPolicy",
        ApiKind::AuthzStart => "StartApiAuthz",
        ApiKind::AuthzMatrix => "ApiAuthzMatrix",
    }
}

fn json_of(r: pb::OrganizerJsonReply, what: &str) -> Result<serde_json::Value, ApiError> {
    serde_json::from_str(&r.json).map_err(|e| ApiError::local(format!("{what}: {e}")))
}

fn json_list(v: serde_json::Value) -> Vec<serde_json::Value> {
    match v {
        serde_json::Value::Array(a) => a,
        _ => Vec::new(),
    }
}

pub enum Msg {
    /// A call needs the owner's passphrase; the client layer waits for the
    /// answer (`None`: no).
    Passphrase {
        wrong: bool,
        answer: Sender<Option<String>>,
    },
    /// No more is asked; with why the daemon takes no passphrase now.
    PassphraseDone(Option<String>),
    Conn(ConnState),
    Event(pb::Event),
    Reply(Reply),
    Error {
        op: &'static str,
        err: ApiError,
    },
}

type Wake = Arc<dyn Fn() + Send + Sync>;

pub struct Backend {
    rt: tokio::runtime::Runtime,
    tx: Sender<Msg>,
    pub rx: Receiver<Msg>,
    client: Arc<Mutex<Option<Client>>>,
    /// While the project waits for its key: a client for giving it. Kept
    /// apart, since every other call would only be refused.
    waiting: Arc<Mutex<Option<Client>>>,
    wake: Wake,
    /// Bumped when the project changes; old connection loops stop.
    conn_gen: Arc<AtomicU64>,
    /// The owner's passphrase lock, for the project open now.
    keys: Mutex<Keys>,
    /// Bumped when those keys are replaced; an open question then ends.
    keys_gen: Arc<AtomicU64>,
}

/// Asks through the UI.
struct AskUi {
    tx: Sender<Msg>,
    wake: Wake,
    gens: Arc<AtomicU64>,
    generation: u64,
}

impl AskUi {
    fn live(&self) -> bool {
        self.gens.load(Ordering::SeqCst) == self.generation
    }

    fn send(&self, m: Msg) {
        let _ = self.tx.send(m);
        (self.wake)();
    }
}

impl oxytalon_api::Asker for AskUi {
    fn ask(&self, wrong: bool) -> Option<String> {
        if !self.live() {
            return None;
        }
        let (answer, rx) = channel();
        self.send(Msg::Passphrase { wrong, answer });
        loop {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(a) => return a,
                // Closing the app or opening another project must not wait
                // for an answer.
                Err(RecvTimeoutError::Timeout) if self.live() => {}
                Err(_) => return None,
            }
        }
    }

    fn done(&self, error: Option<&oxytalon_model::Error>) {
        if self.live() {
            // A last wrong answer is not news.
            let e = error.filter(|e| e.code != oxytalon_model::ErrorCode::PermissionDenied);
            self.send(Msg::PassphraseDone(e.map(|e| e.message.clone())));
        }
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.conn_gen.fetch_add(1, Ordering::SeqCst);
        self.keys_gen.fetch_add(1, Ordering::SeqCst);
    }
}

/// An answer's bytes and how long it took, in milliseconds.
pub type TimedAnswer = (Vec<u8>, Option<i64>);

impl Backend {
    /// `wake` is called after every message (the UI's repaint request).
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> std::io::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("oxytalon-rpc")
            .enable_all()
            .build()?;
        let (tx, rx) = channel();
        Ok(Backend {
            rt,
            tx,
            rx,
            client: Arc::new(Mutex::new(None)),
            waiting: Arc::new(Mutex::new(None)),
            wake: Arc::new(wake),
            conn_gen: Arc::new(AtomicU64::new(0)),
            keys: Mutex::default(),
            keys_gen: Arc::default(),
        })
    }

    /// Forget the passphrase's token and ask anew when a call needs it. The
    /// keys are for the connection made next.
    pub fn new_keys(&self) -> Keys {
        let (tx, wake) = self.sender();
        let generation = self.keys_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let keys = Keys::asking(Box::new(AskUi {
            tx,
            wake,
            gens: self.keys_gen.clone(),
            generation,
        }));
        *self.keys.lock().unwrap_or_else(|p| p.into_inner()) = keys.clone();
        keys
    }

    /// What this client has seen, holds and saved.
    pub fn keys(&self) -> Keys {
        self.keys.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Run a future to completion on the backend's runtime (tests, setup).
    pub fn block_on<F: Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }

    pub fn is_connected(&self) -> bool {
        self.client.lock().is_ok_and(|c| c.is_some())
    }

    fn sender(&self) -> (Sender<Msg>, Wake) {
        (self.tx.clone(), self.wake.clone())
    }

    /// Connect to the endpoint's daemon, starting one first when `start` is
    /// set, the endpoint is local and none answers. Then keep the
    /// connection: when the event stream ends (the daemon stopped),
    /// reconnect every second without starting.
    pub fn open(&self, endpoint: Endpoint, start: bool) {
        let generation = self.conn_gen.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut c) = self.client.lock() {
            *c = None;
        }
        let (tx, wake) = self.sender();
        let slot = self.client.clone();
        let waiting = self.waiting.clone();
        let gens = self.conn_gen.clone();
        let keys = self.new_keys();
        self.rt.spawn(async move {
            let send = |m: Msg| {
                let _ = tx.send(m);
                wake();
            };
            let live = || gens.load(Ordering::SeqCst) == generation;
            let mut start = start && endpoint.can_start();
            let remote = endpoint.remote_project().is_some();
            while live() {
                send(Msg::Conn(ConnState::Connecting));
                let client = match endpoint.connect(keys.clone()).await {
                    Ok(c) => Ok(c),
                    Err(_) if start => {
                        start = false;
                        send(Msg::Conn(ConnState::Starting));
                        match start_daemon(&endpoint, &keys).await {
                            Ok(c) => Ok(c),
                            Err(e) => {
                                if e.code == "conflict"
                                    && !remote
                                    && let Some(p) = oxytalon_api::host::running().await
                                    && live()
                                {
                                    send(Msg::Reply(Reply::OtherServer(p)));
                                }
                                if live() {
                                    send(Msg::Conn(ConnState::Failed(e)));
                                }
                                return;
                            }
                        }
                    }
                    // ssh refused (authentication, host key): retrying
                    // would only repeat it (and may get the address
                    // banned), so stop until the user retries.
                    Err(e) if remote && e.code == "permission_denied" => {
                        if live() {
                            send(Msg::Conn(ConnState::Failed(e)));
                        }
                        return;
                    }
                    Err(e) => Err(e.message),
                };
                if !live() {
                    return;
                }
                match client {
                    Ok(c) => {
                        // Start a daemon only on open: once connected, a
                        // stopped daemon was stopped on purpose.
                        start = false;
                        pump(c, &slot, &waiting, &send, &live).await;
                        if live() {
                            send(Msg::Conn(ConnState::Disconnected(
                                "the daemon closed the connection".into(),
                            )));
                        }
                    }
                    Err(e) => send(Msg::Conn(ConnState::Disconnected(e))),
                }
                // Each remote attempt is an ssh login: try less often.
                let pause = if remote { 3 } else { 1 };
                tokio::time::sleep(Duration::from_secs(pause)).await;
            }
        });
    }

    /// Use an existing client (an in-process engine in tests) instead of a
    /// project's socket. Events are pumped as for a daemon.
    pub fn attach(&self, client: Client) {
        let generation = self.conn_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, wake) = self.sender();
        let slot = self.client.clone();
        let waiting = self.waiting.clone();
        let gens = self.conn_gen.clone();
        self.rt.spawn(async move {
            let send = |m: Msg| {
                let _ = tx.send(m);
                wake();
            };
            let live = || gens.load(Ordering::SeqCst) == generation;
            pump(client, &slot, &waiting, &send, &live).await;
        });
    }

    /// Stop the connection loop and forget the client.
    pub fn close(&self) {
        self.new_keys();
        self.conn_gen.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut c) = self.client.lock() {
            *c = None;
        }
    }

    /// Run one RPC off the UI thread and post its result.
    pub fn call<F, Fut>(&self, op: &'static str, f: F)
    where
        F: FnOnce(Client) -> Fut + Send + 'static,
        Fut: Future<Output = Result<Reply, ApiError>> + Send + 'static,
    {
        let (tx, wake) = self.sender();
        let client = self.client.lock().ok().and_then(|c| c.clone());
        let Some(client) = client else {
            let _ = tx.send(Msg::Error {
                op,
                err: ApiError {
                    code: "unavailable".into(),
                    message: "not connected to a daemon".into(),
                },
            });
            wake();
            return;
        };
        self.rt.spawn(async move {
            let msg = match f(client).await {
                Ok(r) => Msg::Reply(r),
                Err(err) => Msg::Error { op, err },
            };
            let _ = tx.send(msg);
            wake();
        });
    }

    pub fn status(&self) {
        self.call("Status", |mut c| async move {
            let status = c.status(pb::StatusRequest {}).await?.into_inner();
            Ok(Reply::Status(Box::new(status)))
        });
    }

    pub fn proxy_status(&self) {
        self.call("ProxyStatus", |mut c| async move {
            Ok(Reply::Proxy(
                c.proxy_status(pb::ProxyStatusRequest {})
                    .await?
                    .into_inner(),
            ))
        });
    }

    pub fn start_proxy(&self, listen: String) {
        self.call("StartProxy", |mut c| async move {
            let r = c
                .start_proxy(pb::StartProxyRequest {
                    listen,
                    allow_remote: false,
                })
                .await?;
            Ok(Reply::Proxy(r.into_inner()))
        });
    }

    /// Start the proxy as the daemon would: the saved listeners that start
    /// with it, or, when there are none, one on `listen` (empty: the
    /// daemon's default). Only the caller's own: a colleague's listeners stay
    /// as they are.
    pub fn start_proxy_as_saved(&self, listen: String) {
        self.call("StartProxy", |mut c| async move {
            let me = c
                .proxy_status(pb::ProxyStatusRequest {})
                .await?
                .into_inner()
                .person;
            let saved = c
                .get_proxy_listeners(pb::GetProxyListenersRequest {})
                .await?
                .into_inner()
                .listeners;
            let mut rows = saved
                .into_iter()
                .filter(|l| l.start_with_daemon && l.person == me)
                .peekable();
            if rows.peek().is_none() {
                let r = c
                    .start_proxy(pb::StartProxyRequest {
                        listen,
                        allow_remote: false,
                    })
                    .await?;
                return Ok(Reply::Proxy(r.into_inner()));
            }
            // One that cannot start does not keep the others from it.
            let mut failed = None;
            for l in rows {
                let req = pb::ProxyListenerName { name: l.name };
                if let Err(e) = c.start_proxy_listener(req).await {
                    failed.get_or_insert(e);
                }
            }
            if let Some(e) = failed {
                return Err(e.into());
            }
            Ok(Reply::Proxy(
                c.proxy_status(pb::ProxyStatusRequest {})
                    .await?
                    .into_inner(),
            ))
        });
    }

    pub fn stop_proxy(&self) {
        self.call("StopProxy", |mut c| async move {
            Ok(Reply::Proxy(
                c.stop_proxy(pb::StopProxyRequest { person: None })
                    .await?
                    .into_inner(),
            ))
        });
    }

    /// History logging settings and what was not recorded.
    pub fn proxy_logging(&self) {
        self.call("GetProxyLogging", |mut c| async move {
            let r = c
                .get_proxy_logging(pb::GetProxyLoggingRequest {})
                .await?
                .into_inner();
            Ok(Reply::ProxyLogging(Box::new(r)))
        });
    }

    /// Replace the history logging settings.
    pub fn set_proxy_logging(&self, settings: pb::ProxyLoggingSettings) {
        self.call("SetProxyLogging", |mut c| async move {
            let r = c.set_proxy_logging(settings).await?.into_inner();
            Ok(Reply::ProxyLogging(Box::new(r)))
        });
    }

    /// The response modification toggles.
    pub fn response_mods(&self) {
        self.call("GetResponseMods", |mut c| async move {
            let r = c
                .get_response_mods(pb::GetResponseModsRequest {})
                .await?
                .into_inner();
            Ok(Reply::ResponseMods(r))
        });
    }

    /// The HTTP version and connection switches.
    pub fn proxy_connection(&self) {
        self.call("GetProxyConnection", |mut c| async move {
            let r = c
                .get_proxy_connection(pb::GetProxyConnectionRequest {})
                .await?
                .into_inner();
            Ok(Reply::ProxyConnection(r))
        });
    }

    /// The PwnFox switch.
    pub fn pwnfox(&self) {
        self.call("GetPwnFox", |mut c| async move {
            let r = c.get_pwn_fox(pb::GetPwnFoxRequest {}).await?.into_inner();
            Ok(Reply::PwnFox(r))
        });
    }

    /// Switch PwnFox support on or off.
    pub fn set_pwnfox(&self, enabled: bool) {
        self.call("SetPwnFox", move |mut c| async move {
            let r = c
                .set_pwn_fox(pb::PwnFoxSettings {
                    enabled: Some(enabled),
                })
                .await?
                .into_inner();
            Ok(Reply::PwnFox(r))
        });
    }

    /// The Collaborator Everywhere settings (injected headers and host globs).
    pub fn collab_everywhere(&self) {
        self.call("GetCollabEverywhere", |mut c| async move {
            let r = c
                .get_collab_everywhere(pb::GetCollabEverywhereRequest {})
                .await?
                .into_inner();
            Ok(Reply::CollabEverywhere(r))
        });
    }

    /// Replace the Collaborator Everywhere headers and host globs.
    pub fn set_collab_everywhere(&self, headers: Vec<String>, hosts: Vec<String>) {
        self.call("SetCollabEverywhere", move |mut c| async move {
            let r = c
                .set_collab_everywhere(pb::CollabEverywhereSettings { headers, hosts })
                .await?
                .into_inner();
            Ok(Reply::CollabEverywhere(r))
        });
    }

    /// Replace the HTTP version and connection switches.
    pub fn set_proxy_connection(&self, s: pb::ProxyConnectionSettings) {
        self.call("SetProxyConnection", move |mut c| async move {
            let r = c.set_proxy_connection(s).await?.into_inner();
            Ok(Reply::ProxyConnection(r))
        });
    }

    /// The user's defaults for new projects, on the daemon's host.
    pub fn project_defaults(&self) {
        self.call("GetProjectDefaults", |mut c| async move {
            let r = c
                .get_project_defaults(pb::GetProjectDefaultsRequest {})
                .await?
                .into_inner();
            Ok(Reply::ProjectDefaults(r))
        });
    }

    /// Save this project's settings of `sections` (empty: all) as the
    /// defaults for new projects.
    pub fn save_project_defaults(&self, sections: Vec<String>) {
        self.call("SaveProjectDefaults", move |mut c| async move {
            let r = c
                .save_project_defaults(pb::ProjectDefaultsSections { sections })
                .await?
                .into_inner();
            Ok(Reply::ProjectDefaults(r))
        });
    }

    /// Remove `sections` (empty: all) from the defaults for new projects.
    pub fn clear_project_defaults(&self, sections: Vec<String>) {
        self.call("ClearProjectDefaults", move |mut c| async move {
            let r = c
                .clear_project_defaults(pb::ProjectDefaultsSections { sections })
                .await?
                .into_inner();
            Ok(Reply::ProjectDefaults(r))
        });
    }

    /// Replace the response modification toggles; `confirm_risky` switches
    /// on a risky one.
    pub fn set_response_mods(&self, mods: Vec<pb::ResponseMod>, confirm_risky: bool) {
        self.call("SetResponseMods", move |mut c| async move {
            let r = c
                .set_response_mods(pb::SetResponseModsRequest {
                    mods,
                    confirm_risky,
                })
                .await?
                .into_inner();
            Ok(Reply::ResponseMods(r))
        });
    }

    /// The saved proxy listeners and what runs.
    pub fn proxy_listeners(&self) {
        self.call("GetProxyListeners", |mut c| async move {
            Ok(Reply::ProxyListeners(
                c.get_proxy_listeners(pb::GetProxyListenersRequest {})
                    .await?
                    .into_inner(),
            ))
        });
    }

    /// Replace the listener table; running listeners follow it.
    pub fn set_proxy_listeners(&self, listeners: Vec<pb::ProxyListener>) {
        self.call("SetProxyListeners", |mut c| async move {
            Ok(Reply::ProxyListeners(
                c.set_proxy_listeners(pb::SetProxyListenersRequest { listeners })
                    .await?
                    .into_inner(),
            ))
        });
    }

    /// The resource pools with their live budgets.
    pub fn resource_pools(&self) {
        self.call("GetResourcePools", |mut c| async move {
            Ok(Reply::ResourcePools(
                c.get_resource_pools(pb::GetResourcePoolsRequest {})
                    .await?
                    .into_inner(),
            ))
        });
    }

    /// Replace the resource pool table.
    pub fn set_resource_pools(&self, pools: Vec<pb::ResourcePool>) {
        self.call("SetResourcePools", |mut c| async move {
            Ok(Reply::ResourcePools(
                c.set_resource_pools(pb::SetResourcePoolsRequest { pools })
                    .await?
                    .into_inner(),
            ))
        });
    }

    /// Start (`true`) or stop one saved listener.
    pub fn run_proxy_listener(&self, name: String, start: bool) {
        let what = if start {
            "StartProxyListener"
        } else {
            "StopProxyListener"
        };
        self.call(what, move |mut c| async move {
            let req = pb::ProxyListenerName { name };
            let r = if start {
                c.start_proxy_listener(req).await?
            } else {
                c.stop_proxy_listener(req).await?
            };
            Ok(Reply::ProxyListeners(r.into_inner()))
        });
    }

    /// Fetch the project CA over the API (never from the project directory)
    /// and write it as PEM to `path`, a file on the app's machine.
    pub fn export_ca(&self, path: PathBuf) {
        self.call("CaCertificate", |mut c| async move {
            let pem = c
                .ca_certificate(pb::CaCertificateRequest {})
                .await?
                .into_inner()
                .pem;
            let p = path.clone();
            tokio::task::spawn_blocking(move || std::fs::write(&p, pem))
                .await
                .map_err(|e| ApiError::local(e.to_string()))?
                .map_err(|e| ApiError::local(format!("{}: {e}", path.display())))?;
            Ok(Reply::Info(format!(
                "CA certificate saved to {}",
                path.display()
            )))
        });
    }

    /// What the project CA is.
    pub fn ca_info(&self) {
        self.call("GetCaInfo", |mut c| async move {
            let i = c.get_ca_info(pb::GetCaInfoRequest {}).await?.into_inner();
            Ok(Reply::CaInfo(Box::new(i), false))
        });
    }

    /// Export the CA certificate and its private key to two files on the
    /// app's machine; the key file is created new and owner-only. The
    /// person has confirmed it.
    pub fn export_ca_key(&self, cert_path: PathBuf, key_path: PathBuf) {
        self.call("ExportCaKey", |mut c| async move {
            let r = c
                .export_ca_key(pb::ExportCaKeyRequest { confirm: true })
                .await?
                .into_inner();
            let (cp, kp) = (cert_path.clone(), key_path.clone());
            tokio::task::spawn_blocking(move || -> Result<(), ApiError> {
                write_new_private(&kp, r.key_pem.as_bytes())?;
                std::fs::write(&cp, r.cert_pem)
                    .map_err(|e| ApiError::local(format!("{}: {e}", cp.display())))
            })
            .await
            .map_err(|e| ApiError::local(e.to_string()))??;
            Ok(Reply::Info(format!(
                "CA certificate saved to {}, private key to {}",
                cert_path.display(),
                key_path.display()
            )))
        });
    }

    /// Import a CA from a certificate and a PKCS#8 key on the app's machine.
    pub fn import_ca(&self, cert_path: PathBuf, key_path: PathBuf) {
        self.call("ImportCa", |mut c| async move {
            let read = |p: PathBuf| async move {
                tokio::fs::read_to_string(&p)
                    .await
                    .map_err(|e| ApiError::local(format!("{}: {e}", p.display())))
            };
            let cert_pem = read(cert_path).await?;
            let key_pem = read(key_path).await?;
            let i = c
                .import_ca(pb::ImportCaRequest { cert_pem, key_pem })
                .await?
                .into_inner();
            Ok(Reply::CaInfo(Box::new(i), true))
        });
    }

    /// Make a new project CA and leaf key.
    pub fn regenerate_ca(&self) {
        self.call("RegenerateCa", |mut c| async move {
            let i = c
                .regenerate_ca(pb::RegenerateCaRequest {})
                .await?
                .into_inner();
            Ok(Reply::CaInfo(Box::new(i), true))
        });
    }

    /// Launch a managed browser on this machine for the connected daemon's
    /// project (proxy started on a free loopback port if it is not
    /// running), then wait for it on a thread of its own and remove its
    /// profile when it exits. For a remote endpoint the proxy is forwarded
    /// to a loopback port here over ssh for as long as the browser runs.
    ///
    /// The browser is linked (`oxytalon_browser::link`). For a local project
    /// the `oxytalon` binary holds it, so it survives closing the app; with a
    /// binary that cannot (an older one), it is opened without the link. For
    /// a remote project the app holds the link and the forward itself.
    ///
    /// `isolated`: in the operating system's sandbox, or not at all.
    pub fn open_browser(
        &self,
        browser: Option<PathBuf>,
        url: Option<String>,
        endpoint: Option<&Endpoint>,
        isolated: bool,
    ) {
        let (tx, wake) = self.sender();
        let opts = oxytalon_browser::Options {
            browser,
            url,
            extra_args: Vec::new(),
            detach: false,
            daemon_is_local: endpoint.is_some_and(|e| e.local_project().is_some()),
            remote: endpoint.and_then(|e| e.remote_project()).cloned(),
            link: true,
            isolated,
            helper: isolated.then(crate::daemon::cli_binary),
        };
        let project = endpoint
            .and_then(|e| e.local_project())
            .map(Path::to_path_buf);
        let keys = self.keys();
        self.call("OpenBrowser", move |mut c| async move {
            use oxytalon_browser::holder::{HoldError, Holder};
            type Wait =
                Box<dyn FnOnce() -> Result<oxytalon_browser::Exited, oxytalon_model::Error> + Send>;
            let refused = |e: oxytalon_model::Error| ApiError {
                code: e.code.as_str().to_string(),
                message: e.message,
            };
            let mut opts = opts;
            let mut held = None;
            if let Some(project) = project {
                // The process that holds the browser cannot ask.
                c.lock_status(pb::LockStatusRequest { require: true })
                    .await?;
                let (o, token) = (opts.clone(), keys.token());
                let r = tokio::task::spawn_blocking(move || {
                    let cli = crate::daemon::cli_binary();
                    Holder::open(&cli, &project, &o, token.as_deref())
                })
                .await
                .map_err(|e| ApiError::local(e.to_string()))?;
                match r {
                    Ok(h) => held = Some(h),
                    Err(HoldError::Refused(e)) => return Err(refused(e)),
                    Err(HoldError::NoHolder(why)) if isolated => {
                        return Err(ApiError::local(format!(
                            "the browser was not opened, because it could not be isolated: {why}"
                        )));
                    }
                    Err(HoldError::NoHolder(_)) => opts.link = false,
                }
            }
            let (launched, wait): (_, Wait) = match held {
                Some(h) => (h.launched().clone(), Box::new(move || h.wait())),
                None => {
                    let r = oxytalon_browser::open(&mut c, &opts)
                        .await
                        .map_err(refused)?;
                    (r.launched().clone(), Box::new(move || r.wait()))
                }
            };
            let pid = launched.pid;
            // A plain thread, not the runtime's blocking pool: closing the
            // app must not wait for the browser.
            std::thread::spawn(move || {
                let r = wait().map_err(|e| ApiError::local(e.message));
                let _ = tx.send(Msg::Reply(Reply::BrowserClosed(pid, r)));
                wake();
            });
            Ok(Reply::BrowserOpened(Box::new(launched)))
        });
    }

    /// Draw a response body as a webpage with a headless browser on this
    /// machine (`oxytalon_browser::snapshot`), off the UI thread. With
    /// `resources`, the page's loads go through the project's proxy
    /// (started on a free loopback port if it is not running, as for the
    /// managed browser). The picture comes back decoded, with the rows
    /// under the page's end cut.
    pub fn render_page(&self, job: RenderJob) -> Receiver<Result<Rendered, String>> {
        let (tx, rx) = channel();
        let wake = self.wake.clone();
        let client = self.client.lock().ok().and_then(|c| c.clone());
        self.rt.spawn(async move {
            let r = render_job(client, job).await;
            let _ = tx.send(r);
            wake();
        });
        rx
    }

    /// One call whose answer the caller polls itself (like
    /// [`Backend::render_page`]): views that keep their own pending state
    /// (the gRPC panels) use it instead of a [`Reply`].
    fn polled<T, F, Fut>(&self, f: F) -> Receiver<Result<T, String>>
    where
        T: Send + 'static,
        F: FnOnce(Client) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, Status>> + Send + 'static,
    {
        self.polled_by(&self.client, f)
    }

    fn polled_by<T, F, Fut>(
        &self,
        slot: &Mutex<Option<Client>>,
        f: F,
    ) -> Receiver<Result<T, String>>
    where
        T: Send + 'static,
        F: FnOnce(Client) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, Status>> + Send + 'static,
    {
        let (tx, rx) = channel();
        let wake = self.wake.clone();
        let client = slot.lock().ok().and_then(|c| c.clone());
        self.rt.spawn(async move {
            let r = match client {
                Some(c) => f(c).await.map_err(|s| {
                    let e = ApiError::from(s);
                    format!("{}: {}", e.code, e.message)
                }),
                None => Err("not connected to a daemon".to_string()),
            };
            let _ = tx.send(r);
            wake();
        });
        rx
    }

    /// Tell the others what this window has open (`SetOpen`). Nobody waits for
    /// the answer: an older daemon does not know the call.
    pub fn set_open(&self, client: String, things: Vec<String>) {
        drop(self.polled(|mut c| async move {
            c.set_open(pb::SetOpenRequest { client, things }).await?;
            Ok(())
        }));
    }

    /// What everybody has open (`ListOpen`), polled by `together_tick`.
    pub fn list_open(&self) -> Receiver<Result<Vec<pb::Open>, String>> {
        self.polled(|mut c| async move {
            Ok(c.list_open(pb::ListOpenRequest {}).await?.into_inner().open)
        })
    }

    /// The built-in playbooks (`ListPlaybooks`), polled by the Playbooks view.
    pub fn list_playbooks(&self) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(|mut c| async move {
            let r = c
                .list_playbooks(pb::ListPlaybooksRequest {})
                .await?
                .into_inner();
            serde_json::from_str(&r.json)
                .map_err(|e| Status::internal(format!("playbook list: {e}")))
        })
    }

    /// Start a playbook, or preview it (`dry_run` in the JSON), polled.
    pub fn start_playbook(&self, req: serde_json::Value) -> Receiver<Result<pb::Job, String>> {
        self.polled(move |mut c| async move {
            Ok(c.start_playbook(pb::PlaybookJsonRequest {
                json: req.to_string(),
            })
            .await?
            .into_inner())
        })
    }

    /// A console call (`list`, `get`, `start`, `stop` or `shell`) with a JSON
    /// body, polled by the Console view. The reply's JSON is parsed.
    pub fn console(
        &self,
        which: &'static str,
        body: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let req = pb::ConsoleJsonRequest {
                json: body.to_string(),
            };
            let r = match which {
                "list" => c.console_list(req).await,
                "get" => c.console_get(req).await,
                "start" => c.console_start(req).await,
                "stop" => c.console_stop(req).await,
                "shell" => c.console_shell_set(req).await,
                _ => unreachable!("unknown console call {which}"),
            }?
            .into_inner();
            serde_json::from_str(&r.json).map_err(|e| Status::internal(format!("console: {e}")))
        })
    }

    /// A Stepper call with its body, polled by the Stepper view. The
    /// reply's JSON is parsed.
    pub fn stepper(
        &self,
        call: StepperCall,
        body: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let json = body.to_string();
            let r = match call {
                StepperCall::List => c.workflow_list(pb::WorkflowListRequest {}).await,
                StepperCall::Save => {
                    c.workflow_save(pb::WorkflowSaveRequest {
                        definition_json: json,
                    })
                    .await
                }
                StepperCall::Delete => {
                    let name = body["name"].as_str().unwrap_or_default().to_string();
                    c.workflow_delete(pb::WorkflowDeleteRequest { name })
                        .await?;
                    return Ok(body);
                }
                StepperCall::Run => {
                    c.workflow_run(pb::WorkflowRunRequest { spec_json: json })
                        .await
                }
                StepperCall::FromFlows => {
                    c.workflow_from_flows(pb::WorkflowDebugRequest { json })
                        .await
                }
                StepperCall::Reading => c.workflow_reading(pb::WorkflowDebugRequest { json }).await,
            }?
            .into_inner();
            serde_json::from_str(&r.json).map_err(|e| Status::internal(format!("workflow: {e}")))
        })
    }

    /// A flow's answer (head and decoded body, up to `max` body bytes) and
    /// how long it took, polled by the view that asked.
    pub fn answer_polled(&self, id: i64, max: u32) -> Receiver<Result<TimedAnswer, String>> {
        self.polled(move |mut c| async move {
            let f = c
                .get_flow(pb::GetFlowRequest {
                    id,
                    max_bytes: max,
                    offset: 0,
                    decoded: true,
                    hide_credentials: false,
                })
                .await?
                .into_inner()
                .flow
                .ok_or_else(|| Status::internal("GetFlow returned no flow"))?;
            let ms = f.duration_ms;
            Ok((
                f.response
                    .map(|m| {
                        let m = crate::state::decoded_message(m);
                        [m.head, m.body]
                            .into_iter()
                            .flatten()
                            .flat_map(|p| p.data)
                            .collect()
                    })
                    .unwrap_or_default(),
                ms,
            ))
        })
    }

    /// One job's results (the first `limit`), polled by the view that asked.
    pub fn job_results_polled(
        &self,
        job_id: i64,
        limit: u32,
    ) -> Receiver<Result<pb::ListJobResultsReply, String>> {
        self.polled(move |mut c| async move {
            Ok(c.list_job_results(pb::ListJobResultsRequest {
                job_id,
                limit,
                ..Default::default()
            })
            .await?
            .into_inner())
        })
    }

    /// Findings for a filter, polled by the view that asked (kept apart
    /// from the Findings view's own list).
    pub fn findings_polled(
        &self,
        filter: pb::FindingFilter,
    ) -> Receiver<Result<pb::ListFindingsReply, String>> {
        self.polled(move |mut c| async move {
            Ok(c.list_findings(pb::ListFindingsRequest {
                filter: Some(filter),
                limit: 0,
                offset: 0,
            })
            .await?
            .into_inner())
        })
    }

    /// A findings JSON call ([`FindingsCall`]), its answer polled by the
    /// caller (the Findings view's verification panel and rule editor).
    pub fn findings_json(
        &self,
        call: FindingsCall,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::FindingsJsonRequest {
                json: req.to_string(),
            };
            let reply = match call {
                FindingsCall::Proof => c.get_finding_proof(r).await?,
                FindingsCall::SuppressGet => c.get_suppress_rules(r).await?,
                FindingsCall::SuppressSet => c.set_suppress_rules(r).await?,
                FindingsCall::SuppressTest => c.test_suppress_rules(r).await?,
                FindingsCall::SuppressSuggest => c.suggest_suppress_rule(r).await?,
            }
            .into_inner();
            serde_json::from_str(&reply.json)
                .map_err(|e| Status::internal(format!("findings reply: {e}")))
        })
    }

    /// Write down a finding by hand (`RecordFinding`), or change one
    /// (`EditFinding`).
    pub fn save_finding(
        &self,
        edit: bool,
        req: serde_json::Value,
    ) -> Receiver<Result<pb::Finding, String>> {
        self.polled(move |mut c| async move {
            let r = pb::FindingsJsonRequest {
                json: req.to_string(),
            };
            Ok(if edit {
                c.edit_finding(r).await?
            } else {
                c.record_finding(r).await?
            }
            .into_inner())
        })
    }

    /// Where a flow's request values come back in its response
    /// (`FlowReflections`).
    pub fn flow_reflections(&self, flow: i64) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::SearchJsonRequest {
                json: serde_json::json!({ "flow": flow }).to_string(),
            };
            let reply = c.flow_reflections(r).await?.into_inner();
            serde_json::from_str(&reply.json)
                .map_err(|e| Status::internal(format!("reflections reply: {e}")))
        })
    }

    /// One attachment (`GetFindingAttachment`), a PNG decoded off the UI
    /// thread into a picture at most `max_side` pixels each way.
    pub fn finding_picture(&self, id: i64, max_side: usize) -> Receiver<Result<Rendered, String>> {
        let (tx, rx) = channel();
        let wake = self.wake.clone();
        let client = self.client.lock().ok().and_then(|c| c.clone());
        self.rt.spawn(async move {
            let r = async {
                let mut c = client.ok_or("not connected to a daemon")?;
                let r = c
                    .get_finding_attachment(pb::FindingsJsonRequest {
                        json: serde_json::json!({ "id": id }).to_string(),
                    })
                    .await
                    .map_err(|s| {
                        let e = ApiError::from(s);
                        format!("{}: {}", e.code, e.message)
                    })?
                    .into_inner();
                let v: serde_json::Value =
                    serde_json::from_str(&r.json).map_err(|e| format!("attachment: {e}"))?;
                picture_of(&v, max_side)
            }
            .await;
            let _ = tx.send(r);
            wake();
        });
        rx
    }

    /// Preview a retest (`StartRetest` with `dry_run`): the plan as a job
    /// in state `preview`, polled by the caller.
    pub fn retest_preview(
        &self,
        mut req: pb::StartRetestRequest,
    ) -> Receiver<Result<pb::Job, String>> {
        req.dry_run = true;
        self.polled(move |mut c| async move { Ok(c.start_retest(req).await?.into_inner()) })
    }

    /// Start a retest job; it shows in the Fuzzer's job list.
    pub fn start_retest(&self, mut req: pb::StartRetestRequest) {
        req.dry_run = false;
        self.call("StartRetest", move |mut c| async move {
            let j = c.start_retest(req).await?.into_inner();
            Ok(Reply::JobStarted(Box::new(j)))
        });
    }

    /// A gRPC read (`GrpcDecode` or `GrpcSchemas`), its JSON answer polled
    /// by the caller.
    pub fn grpc_json(
        &self,
        call: GrpcCall,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::ApiJsonRequest {
                json: req.to_string(),
            };
            let reply = match call {
                GrpcCall::Decode => c.grpc_decode(r).await?,
                GrpcCall::Schemas => c.grpc_schemas(r).await?,
            }
            .into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// A global-search call, polled by the caller.
    pub fn search_json(
        &self,
        call: SearchCall,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::SearchJsonRequest {
                json: req.to_string(),
            };
            let reply = match call {
                SearchCall::Find => c.global_search(r).await?,
                SearchCall::Export => c.export_search(r).await?,
                SearchCall::History => c.search_history(r).await?,
                SearchCall::ClearHistory => c.clear_search_history(r).await?,
                SearchCall::Saved => c.list_saved_searches(r).await?,
                SearchCall::Save => c.save_search(r).await?,
                SearchCall::Delete => c.delete_saved_search(r).await?,
                SearchCall::Alerts => c.list_search_alerts(r).await?,
                SearchCall::ResolveAlerts => c.resolve_search_alerts(r).await?,
            }
            .into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// A marketplace call, polled by the caller.
    pub fn market_json(
        &self,
        call: MarketCall,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::MarketJsonRequest {
                json: req.to_string(),
            };
            let reply = match call {
                MarketCall::Search => c.search_marketplace(r).await?,
                MarketCall::Get => c.get_marketplace_extension(r).await?,
                MarketCall::AddRegistry => c.add_extension_registry(r).await?,
                MarketCall::RemoveRegistry => c.remove_extension_registry(r).await?,
                MarketCall::Refresh => c.refresh_extension_registries(r).await?,
                MarketCall::Review => c.review_market_install(r).await?,
                MarketCall::Install => c.market_install(r).await?,
                MarketCall::Updates => c.get_extension_updates(r).await?,
                MarketCall::CheckDaily => c.set_extension_update_check(r).await?,
                MarketCall::AllowWithdrawn => c.allow_withdrawn_extension(r).await?,
                MarketCall::Settings => c.get_extension_settings(r).await?,
                MarketCall::SetSettings => c.set_extension_settings(r).await?,
            }
            .into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// Keep an extension at its version, or let it change again.
    pub fn pin_extension(
        &self,
        id: String,
        pinned: bool,
    ) -> Receiver<Result<pb::ExtensionInfo, String>> {
        self.polled(move |mut c| async move {
            let r = c.pin_extension(pb::PinExtensionRequest { id, pinned });
            Ok(r.await?.into_inner())
        })
    }

    /// Go back to `version`, the one the daemon kept.
    pub fn roll_back_extension(
        &self,
        id: String,
        version: String,
        accept_publisher_change: bool,
    ) -> Receiver<Result<pb::ExtensionInfo, String>> {
        self.polled(move |mut c| async move {
            let r = c.roll_back_extension(pb::RollBackExtensionRequest {
                id,
                version,
                accept_publisher_change,
            });
            Ok(r.await?.into_inner())
        })
    }

    /// A call of the notebook, polled by the caller.
    pub fn notes_json(
        &self,
        call: NotesCall,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::NotesJsonRequest {
                json: req.to_string(),
            };
            let reply = match call {
                NotesCall::List => c.list_notes(r).await?,
                NotesCall::Get => c.get_note(r).await?,
                NotesCall::Save => c.save_note(r).await?,
                NotesCall::Delete => c.delete_note(r).await?,
                NotesCall::Move => c.move_replay_sessions(r).await?,
            }
            .into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// Write notes and their pictures to files on this computer
    /// (`ExportNotes`), polled by the caller.
    pub fn export_notes(
        &self,
        filter: serde_json::Value,
        file: PathBuf,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            oxytalon_api::notebook::export(&mut c, filter, &file)
                .await
                .map_err(oxytalon_api::to_status)
        })
    }

    /// Keep a pasted picture (`AddNotePicture`), made a PNG off the UI
    /// thread; gives its id.
    pub fn add_note_picture(&self, image: Arc<egui::ColorImage>) -> Receiver<Result<i64, String>> {
        self.polled(move |mut c| async move {
            let png = tokio::task::spawn_blocking(move || png_of(&image))
                .await
                .map_err(|e| Status::internal(e.to_string()))?
                .map_err(Status::invalid_argument)?;
            let v = oxytalon_api::notebook::add_picture(&mut c, &png)
                .await
                .map_err(oxytalon_api::to_status)?;
            v["id"]
                .as_i64()
                .ok_or_else(|| Status::internal("the picture has no id"))
        })
    }

    /// A note's picture (`GetNotePicture`), decoded off the UI thread, at
    /// most `max_side` pixels each way.
    pub fn note_picture(&self, id: i64, max_side: usize) -> Receiver<Result<Rendered, String>> {
        self.polled(move |mut c| async move {
            let (_, png) = oxytalon_api::notebook::picture(&mut c, id)
                .await
                .map_err(oxytalon_api::to_status)?;
            tokio::task::spawn_blocking(move || decode_png(&png, max_side))
                .await
                .map_err(|e| Status::internal(e.to_string()))?
                .map_err(Status::internal)
        })
    }

    /// The notes that mention a thing (`ListNotes`) and, for a flow, its
    /// highlight and comment.
    pub fn notes_about(
        &self,
        kind: &'static str,
        id: i64,
        flow: Option<i64>,
    ) -> Receiver<Result<(Option<pb::FlowSummary>, serde_json::Value), String>> {
        self.polled(move |mut c| async move {
            let marks = match flow {
                Some(id) => c
                    .query_flows(pb::QueryFlowsRequest {
                        query: format!("id={id}"),
                        limit: 1,
                        ..Default::default()
                    })
                    .await?
                    .into_inner()
                    .flows
                    .pop(),
                None => None,
            };
            let req = serde_json::json!({ "mentions": { "kind": kind, "id": id } });
            let r = c
                .list_notes(pb::NotesJsonRequest {
                    json: req.to_string(),
                })
                .await?
                .into_inner();
            let notes =
                serde_json::from_str(&r.json).map_err(|e| Status::internal(e.to_string()))?;
            Ok((marks, notes))
        })
    }

    /// A call of the Logger's request table, polled by the caller.
    pub fn logger_json(
        &self,
        call: LoggerCall,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::LoggerJsonRequest {
                json: req.to_string(),
            };
            let reply = match call {
                LoggerCall::Table => c.logger_table(r).await?,
                LoggerCall::Export => c.logger_export(r).await?,
                LoggerCall::Views => c.get_logger_views(r).await?,
                LoggerCall::SetView => c.set_logger_view(r).await?,
                LoggerCall::Sends => c.list_sends(r).await?,
            }
            .into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// A message-panes call, polled by the caller.
    pub fn panes_json(
        &self,
        call: PanesCall,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::PanesJsonRequest {
                json: req.to_string(),
            };
            let reply = match call {
                PanesCall::Get => c.get_message_panes(r).await?,
                PanesCall::Set => c.set_message_panes(r).await?,
                PanesCall::Run => c.run_message_panes(r).await?,
            }
            .into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// The accounts of the daemon's machine that may use this project.
    pub fn list_accounts(&self) -> Receiver<Result<Vec<pb::Account>, String>> {
        self.polled(move |mut c| async move {
            let r = pb::ListAccountsRequest {};
            Ok(c.list_accounts(r).await?.into_inner().accounts)
        })
    }

    pub fn change_account(&self, call: AccountCall) -> Receiver<Result<pb::Account, String>> {
        self.polled(move |mut c| async move {
            let reply = match call {
                AccountCall::Allow {
                    account,
                    name,
                    role,
                    person,
                } => {
                    let r = pb::AllowAccountRequest {
                        account,
                        name,
                        role,
                        person,
                    };
                    c.allow_account(r).await?
                }
                AccountCall::Remove(account) => {
                    c.remove_account(pb::RemoveAccountRequest { account })
                        .await?
                }
                AccountCall::Hosts {
                    account,
                    add,
                    remove,
                    limits,
                } => {
                    let r = pb::ChangeAccountHostsRequest {
                        account,
                        add,
                        remove,
                        limits,
                    };
                    c.change_account_hosts(r).await?
                }
            };
            Ok(reply.into_inner())
        })
    }

    /// The stored secrets, by name.
    pub fn list_secrets(&self) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::SecretsJsonRequest { json: "{}".into() };
            let reply = c.list_secrets(r).await?.into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// Forget stored secrets (`{"ids": [...]}`, `{"kind"}` or `{"all"}`).
    pub fn forget_secrets(
        &self,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::SecretsJsonRequest {
                json: req.to_string(),
            };
            let reply = c.forget_secrets(r).await?.into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// Ask the keychain for the key of the stored secrets, and wait while it
    /// asks the person; or open it with the passphrase it is kept under, or an
    /// encrypted project with its recovery key. This is also what a project
    /// that is [`ConnState::Locked`] waits for.
    pub fn open_secret_key(
        &self,
        passphrase: Option<String>,
    ) -> Receiver<Result<serde_json::Value, String>> {
        let json = serde_json::json!({ "passphrase": passphrase }).to_string();
        let waits = self.waiting.lock().is_ok_and(|w| w.is_some());
        let slot = if waits { &self.waiting } else { &self.client };
        self.polled_by(slot, move |mut c| async move {
            let r = pb::SecretsJsonRequest { json };
            let reply = c.open_secret_key(r).await?.into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// Replace that key by a new one, kept in the same place.
    pub fn rotate_secret_key(&self) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::SecretsJsonRequest { json: "{}".into() };
            let reply = c.rotate_secret_key(r).await?.into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// Keep that key with another holder (`keychain` or `key-file`), or
    /// under a `passphrase`.
    pub fn move_secret_key(
        &self,
        holder: &str,
        passphrase: Option<String>,
    ) -> Receiver<Result<serde_json::Value, String>> {
        let json = serde_json::json!({ "holder": holder, "passphrase": passphrase }).to_string();
        self.polled(move |mut c| async move {
            let reply = c
                .move_secret_key(pb::SecretsJsonRequest { json })
                .await?
                .into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// Make a recovery key for an encrypted project, in the place of the one
    /// it has with `replace`. The answer is the only time it is shown.
    pub fn new_recovery_key(&self, replace: bool) -> Receiver<Result<serde_json::Value, String>> {
        let json = serde_json::json!({ "replace": replace }).to_string();
        self.polled(move |mut c| async move {
            let r = pb::SecretsJsonRequest { json };
            let reply = c.new_recovery_key(r).await?.into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// Write a backup of the project, encrypted by its daemon, into the new
    /// file `to` on this computer. `run` says how far it is and can stop it;
    /// whatever ends it early leaves no file.
    pub fn backup(
        &self,
        to: PathBuf,
        passphrase: Option<String>,
        run: Arc<BackupRun>,
    ) -> Receiver<Result<serde_json::Value, String>> {
        let mut req = serde_json::json!({});
        if let Some(p) = passphrase {
            req["passphrase"] = p.into();
        }
        let wake = self.wake.clone();
        self.polled(move |mut c| async move {
            let failed = |e: std::io::Error| Status::internal(format!("{}: {e}", to.display()));
            // Asked first, so that a refusal leaves no file behind.
            if to.exists() {
                return Err(Status::invalid_argument(format!(
                    "{} exists already: a backup goes into a new file",
                    to.display()
                )));
            }
            let req = pb::SecretsJsonRequest {
                json: req.to_string(),
            };
            let mut parts = c.backup(req).await?.into_inner();
            let file = new_private(&to).map_err(failed)?;
            let mut file = Unfinished {
                file: Some(file),
                at: &to,
            };
            while let Some(part) = parts.message().await? {
                if run.stop.load(Ordering::Relaxed) {
                    return Err(Status::cancelled("stopped: there is no backup"));
                }
                let out = file
                    .file
                    .as_mut()
                    .ok_or_else(|| Status::internal("no file"))?;
                std::io::Write::write_all(out, &part.data).map_err(failed)?;
                if !part.json.is_empty() {
                    out.sync_all().map_err(failed)?;
                    file.file = None;
                    return serde_json::from_str(&part.json)
                        .map_err(|e| Status::internal(e.to_string()));
                }
                run.done.store(part.done, Ordering::Relaxed);
                run.total.store(part.total, Ordering::Relaxed);
                wake();
            }
            Err(Status::internal(
                "the daemon stopped before the backup was whole",
            ))
        })
    }

    /// An external-tools call, polled by the caller.
    pub fn pipes_json(
        &self,
        call: PipesCall,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::PipesJsonRequest {
                json: req.to_string(),
            };
            let reply = match call {
                PipesCall::Get => c.get_pipes(r).await?,
                PipesCall::Set => c.set_pipes(r).await?,
                PipesCall::Run => c.run_pipe(r).await?,
            }
            .into_inner();
            serde_json::from_str(&reply.json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    /// Expand transform tags in `input` (not as a request), polled by the
    /// caller: the gRPC JSON editors encode their messages this way.
    pub fn expand_polled(
        &self,
        input: Vec<u8>,
    ) -> Receiver<Result<pb::ExpandTransformReply, String>> {
        self.polled(move |mut c| async move {
            Ok(c.expand_transform(pb::ExpandTransformRequest {
                input,
                ..Default::default()
            })
            .await?
            .into_inner())
        })
    }

    /// Start (or with `"dry_run": true` preview) the `grpc_reflect` job,
    /// polled by the caller.
    pub fn grpc_reflect(&self, req: serde_json::Value) -> Receiver<Result<pb::Job, String>> {
        self.polled(move |mut c| async move {
            Ok(c.start_grpc_reflect(pb::ApiJsonRequest {
                json: req.to_string(),
            })
            .await?
            .into_inner())
        })
    }

    pub fn query(&self, req: PageRequest) {
        self.call("QueryFlows", |mut c| async move {
            let r = c
                .query_flows(pb::QueryFlowsRequest {
                    query: req.query.clone(),
                    limit: req.limit,
                    after_id: req.after_id,
                    oldest_first: req.oldest_first,
                    headers: req.headers.clone(),
                    sort: req.sort.clone(),
                    by_id: req.newer,
                    hide_credentials: false,
                })
                .await;
            Ok(match r {
                Ok(r) => Reply::Page(req, r.into_inner()),
                Err(e) => Reply::PageError(req, e.into()),
            })
        });
    }

    /// The project whose server runs on this computer. Waits for it, two
    /// seconds at most: only for the start of the app.
    pub fn running_server(&self) -> Option<PathBuf> {
        self.block_on(oxytalon_api::host::running())
    }

    /// Stop the server of `other`, to open `next` instead.
    pub fn stop_other(&self, other: PathBuf, next: Endpoint) {
        let (tx, wake) = self.sender();
        let keys = self.new_keys();
        self.rt.spawn(async move {
            let stop = async {
                let mut c = Endpoint::Local(other).connect(keys).await?;
                c.shutdown(pb::ShutdownRequest {})
                    .await
                    .map_err(ApiError::from)
            };
            // The next server waits until this one has ended.
            let _ = tx.send(match stop.await {
                Ok(_) => Msg::Reply(Reply::OtherStopped(next)),
                Err(err) => Msg::Error {
                    op: "stop server",
                    err,
                },
            });
            wake();
        });
    }

    /// Run `oxytalon init` in `project` (off the UI thread), encrypted with
    /// the cipher named or not at all.
    pub fn init_project(&self, project: PathBuf, encrypt: Option<&'static str>) {
        let (tx, wake) = self.sender();
        self.rt.spawn(async move {
            let p = project.clone();
            let r = tokio::task::spawn_blocking(move || {
                crate::daemon::init(&crate::daemon::cli_binary(), &p, encrypt)
            })
            .await
            .map_err(|e| ApiError::local(e.to_string()))
            .and_then(|r| r);
            let _ = tx.send(match r {
                Ok(()) => Msg::Reply(Reply::Initialised(project)),
                Err(err) => Msg::Error { op: "init", err },
            });
            wake();
        });
    }

    /// Run `oxytalon init` on a remote endpoint's host, over ssh.
    pub fn init_remote(&self, endpoint: Endpoint, encrypt: Option<&'static str>) {
        let (tx, wake) = self.sender();
        self.rt.spawn(async move {
            let r = match endpoint.remote_project() {
                Some(r) => r.init(encrypt).await.map(|_| ()).map_err(ApiError::from),
                None => Err(ApiError::local("not a remote project")),
            };
            let _ = tx.send(match r {
                Ok(()) => Msg::Reply(Reply::RemoteInitialised(endpoint)),
                Err(err) => Msg::Error { op: "init", err },
            });
            wake();
        });
    }

    pub fn get_flow(&self, id: i64, offset: u64, max_bytes: u32, purpose: FlowPurpose) {
        self.call("GetFlow", move |mut c| async move {
            let r = c
                .get_flow(pb::GetFlowRequest {
                    id,
                    max_bytes,
                    offset,
                    // The detail view can show bodies decoded; Replay
                    // unpacks compressed responses.
                    decoded: matches!(purpose, FlowPurpose::Detail | FlowPurpose::ReplayResponse),
                    hide_credentials: false,
                })
                .await?
                .into_inner();
            let flow = r
                .flow
                .ok_or_else(|| ApiError::local("GetFlow returned no flow"))?;
            Ok(Reply::Flow(purpose, Box::new(flow)))
        });
    }

    /// The HTTP match-and-replace rules, in order.
    pub fn list_rules(&self) {
        self.call("ListMatchReplaceRules", |mut c| async move {
            let r = c
                .list_match_replace_rules(pb::ListMatchReplaceRulesRequest {})
                .await?;
            Ok(Reply::Rules(r.into_inner().rules))
        });
    }

    /// The match-and-replace presets.
    pub fn rule_presets(&self) {
        self.call("ListMatchReplacePresets", |mut c| async move {
            let r = c
                .list_match_replace_presets(pb::ListMatchReplacePresetsRequest {})
                .await?;
            Ok(Reply::RulePresets(r.into_inner().presets))
        });
    }

    /// The WebSocket match-and-replace rules, in order.
    pub fn list_ws_rules(&self) {
        self.call("ListWsMatchReplaceRules", |mut c| async move {
            let r = c
                .list_ws_match_replace_rules(pb::ListWsMatchReplaceRulesRequest {})
                .await?;
            Ok(Reply::WsRules(r.into_inner().rules))
        });
    }

    /// What a rule, saved or not, does to a stored flow; polled by the rule
    /// dialog.
    pub fn test_rule(
        &self,
        spec: pb::MatchReplaceRuleSpec,
        flow_id: i64,
    ) -> Receiver<Result<pb::TestMatchReplaceRuleReply, String>> {
        self.polled(move |mut c| async move {
            Ok(c.test_match_replace_rule(pb::TestMatchReplaceRuleRequest {
                spec: Some(spec),
                flow_id,
            })
            .await?
            .into_inner())
        })
    }

    pub fn add_rule(&self, spec: pb::MatchReplaceRuleSpec) {
        self.call("AddMatchReplaceRule", move |mut c| async move {
            c.add_match_replace_rule(spec).await?;
            Ok(Reply::RuleDone("added"))
        });
    }

    pub fn update_rule(&self, id: i64, spec: pb::MatchReplaceRuleSpec) {
        self.call("UpdateMatchReplaceRule", move |mut c| async move {
            c.update_match_replace_rule(pb::UpdateMatchReplaceRuleRequest {
                id,
                spec: Some(spec),
            })
            .await?;
            Ok(Reply::RuleDone("saved"))
        });
    }

    pub fn move_rule(&self, id: i64, up: bool) {
        self.call("MoveMatchReplaceRule", move |mut c| async move {
            // The list is newest-last; find the rule's position first.
            let rules = c
                .list_match_replace_rules(pb::ListMatchReplaceRulesRequest {})
                .await?
                .into_inner()
                .rules;
            let pos = rules
                .iter()
                .find(|r| r.id == id)
                .map(|r| r.position)
                .ok_or_else(|| ApiError::local(format!("no rule {id}")))?;
            let to = if up {
                pos.saturating_sub(1).max(1)
            } else {
                (pos + 1).min(rules.len() as u32)
            };
            c.move_match_replace_rule(pb::MoveMatchReplaceRuleRequest { id, position: to })
                .await?;
            Ok(Reply::RuleDone("moved"))
        });
    }

    pub fn delete_rule(&self, id: i64) {
        self.call("DeleteMatchReplaceRule", move |mut c| async move {
            c.delete_match_replace_rule(pb::DeleteMatchReplaceRuleRequest { id })
                .await?;
            Ok(Reply::RuleDone("deleted"))
        });
    }

    pub fn add_ws_rule(&self, spec: pb::WsMatchReplaceRuleSpec) {
        self.call("AddWsMatchReplaceRule", move |mut c| async move {
            c.add_ws_match_replace_rule(spec).await?;
            Ok(Reply::RuleDone("added"))
        });
    }

    pub fn update_ws_rule(&self, id: i64, spec: pb::WsMatchReplaceRuleSpec) {
        self.call("UpdateWsMatchReplaceRule", move |mut c| async move {
            c.update_ws_match_replace_rule(pb::UpdateWsMatchReplaceRuleRequest {
                id,
                spec: Some(spec),
            })
            .await?;
            Ok(Reply::RuleDone("saved"))
        });
    }

    pub fn move_ws_rule(&self, id: i64, up: bool) {
        self.call("MoveWsMatchReplaceRule", move |mut c| async move {
            let rules = c
                .list_ws_match_replace_rules(pb::ListWsMatchReplaceRulesRequest {})
                .await?
                .into_inner()
                .rules;
            let pos = rules
                .iter()
                .find(|r| r.id == id)
                .map(|r| r.position)
                .ok_or_else(|| ApiError::local(format!("no rule {id}")))?;
            let to = if up {
                pos.saturating_sub(1).max(1)
            } else {
                (pos + 1).min(rules.len() as u32)
            };
            c.move_ws_match_replace_rule(pb::MoveWsMatchReplaceRuleRequest { id, position: to })
                .await?;
            Ok(Reply::RuleDone("moved"))
        });
    }

    pub fn delete_ws_rule(&self, id: i64) {
        self.call("DeleteWsMatchReplaceRule", move |mut c| async move {
            c.delete_ws_match_replace_rule(pb::DeleteWsMatchReplaceRuleRequest { id })
                .await?;
            Ok(Reply::RuleDone("deleted"))
        });
    }

    pub fn get_intercept(&self) {
        self.call("GetIntercept", |mut c| async move {
            Ok(Reply::Intercept(
                c.get_intercept(pb::GetInterceptRequest::default())
                    .await?
                    .into_inner(),
            ))
        });
    }

    pub fn set_intercept(&self, s: pb::InterceptSettings) {
        self.call("SetIntercept", |mut c| async move {
            Ok(Reply::Intercept(c.set_intercept(s).await?.into_inner()))
        });
    }

    pub fn list_intercepted(&self) {
        self.call("ListIntercepted", |mut c| async move {
            let r = c
                .list_intercepted(pb::ListInterceptedRequest::default())
                .await?;
            Ok(Reply::InterceptList(r.into_inner().items))
        });
    }

    pub fn get_intercepted(&self, id: u64) {
        self.call("GetIntercepted", move |mut c| async move {
            // With the decoded view, so the editor can switch to it.
            let r = c
                .get_intercepted(pb::GetInterceptedRequest { id, decoded: true })
                .await?;
            Ok(Reply::InterceptItem(r.into_inner()))
        });
    }

    /// Forward a held message: unchanged (`raw` unset) or as edited bytes.
    /// With `decoded`, `raw` holds a decoded body: the daemon removes
    /// Content-Encoding and Transfer-Encoding and sets Content-Length.
    pub fn forward(
        &self,
        id: u64,
        raw: Option<Vec<u8>>,
        update_content_length: bool,
        decoded: bool,
    ) {
        self.forward_with(pb::ForwardInterceptedRequest {
            id,
            raw,
            update_content_length,
            decoded,
            hold_response: false,
        });
    }

    /// As [`Backend::forward`], and hold the response to that request too
    /// when `req` says so.
    pub fn forward_with(&self, mut req: pb::ForwardInterceptedRequest) {
        self.call("ForwardIntercepted", move |mut c| async move {
            let edited = req.raw.is_some();
            req.decoded &= edited;
            let r = c.forward_intercepted(req).await?;
            Ok(Reply::Released(
                r.into_inner(),
                if edited {
                    "forwarded_edited"
                } else {
                    "forwarded"
                },
            ))
        });
    }

    pub fn drop_held(&self, id: u64) {
        self.call("DropIntercepted", move |mut c| async move {
            let r = c
                .drop_intercepted(pb::DropInterceptedRequest { id })
                .await?;
            Ok(Reply::Released(r.into_inner(), "dropped"))
        });
    }

    /// Forward (or drop) these held messages as they were received.
    pub fn release_held(&self, ids: Vec<u64>, drop: bool) {
        self.call("ReleaseIntercepted", move |mut c| async move {
            let r = c
                .release_intercepted(pb::ReleaseInterceptedRequest {
                    ids,
                    all: false,
                    drop,
                    person: None,
                })
                .await?
                .into_inner();
            Ok(Reply::ReleasedMany(r.released.len(), r.gone.len(), drop))
        });
    }

    /// Add an interception rule that leaves a host or a file type alone.
    pub fn skip_intercept(&self, what: pb::skip_intercept_request::What) {
        self.call("SkipIntercept", move |mut c| async move {
            let text = match &what {
                pb::skip_intercept_request::What::Host(h) => h.clone(),
                pb::skip_intercept_request::What::FileExtension(e) => format!(".{e} files"),
            };
            c.skip_intercept(pb::SkipInterceptRequest { what: Some(what) })
                .await?;
            Ok(Reply::Info(format!(
                "{text}: no longer held (change it in Proxy > Settings, Interception rules)"
            )))
        });
    }

    pub fn list_replay(&self) {
        self.call("ListReplaySessions", |mut c| async move {
            let r = c
                .list_replay_sessions(pb::ListReplaySessionsRequest {})
                .await?;
            Ok(Reply::ReplaySessions(r.into_inner().sessions))
        });
        self.call("ListClosedReplaySessions", |mut c| async move {
            // A daemon from before closed sessions has none to show.
            let r = c
                .list_closed_replay_sessions(pb::ListReplaySessionsRequest {})
                .await
                .map(|r| r.into_inner().sessions);
            Ok(Reply::ReplayClosed(r.unwrap_or_default()))
        });
    }

    pub fn create_replay(&self, flow_id: i64) {
        self.call("CreateReplaySession", move |mut c| async move {
            let r = c
                .create_replay_session(pb::CreateReplaySessionRequest {
                    source: Some(pb::create_replay_session_request::Source::FlowId(flow_id)),
                    ..Default::default()
                })
                .await?;
            let s = r
                .into_inner()
                .session
                .ok_or_else(|| ApiError::local("no session in reply"))?;
            Ok(Reply::ReplayCreated(s))
        });
    }

    /// A replay session from pasted text: a URL, a curl command or a
    /// whole request.
    pub fn create_replay_text(&self, text: String) {
        self.call("CreateReplaySession", move |mut c| async move {
            let r = c
                .create_replay_session(pb::CreateReplaySessionRequest {
                    source: Some(pb::create_replay_session_request::Source::Text(text)),
                    ..Default::default()
                })
                .await?
                .into_inner();
            let s = r
                .session
                .ok_or_else(|| ApiError::local("no session in reply"))?;
            Ok(Reply::ReplayPasted(s, r.notes))
        });
    }

    /// A replay session from raw request bytes and a target such as
    /// `https://host:443` (the Intercept view's "Send to Replay").
    pub fn create_replay_raw(&self, url: String, request: Vec<u8>, http_version: String) {
        self.call("CreateReplaySession", move |mut c| async move {
            let r = c
                .create_replay_session(pb::CreateReplaySessionRequest {
                    source: Some(pb::create_replay_session_request::Source::Raw(
                        pb::RawReplaySource {
                            url,
                            request,
                            sni: None,
                            http_version: Some(http_version),
                        },
                    )),
                    ..Default::default()
                })
                .await?;
            let s = r
                .into_inner()
                .session
                .ok_or_else(|| ApiError::local("no session in reply"))?;
            Ok(Reply::ReplayCreated(s))
        });
    }

    pub fn get_replay(&self, id: i64) {
        self.call("GetReplaySession", move |mut c| async move {
            let r = c
                .get_replay_session(pb::GetReplaySessionRequest {
                    session: id.to_string(),
                })
                .await?;
            Ok(Reply::ReplaySession(Box::new(r.into_inner())))
        });
    }

    /// A link that opens a stored message in a browser (`OpenInBrowser`;
    /// `req` is its JSON), opened in a linked browser if there is one. A
    /// draft that was edited is saved first.
    pub fn open_in_browser(&self, req: serde_json::Value, save: Option<(i64, Vec<u8>)>) {
        let (tx, _) = self.sender();
        self.call("OpenInBrowser", move |mut c| async move {
            if let Some((id, request)) = save {
                let s = update_request(&mut c, id, request).await?;
                let _ = tx.send(Msg::Reply(Reply::ReplaySaved(s)));
            }
            let link_only = req["link_only"].clone();
            let json = req.to_string();
            let r = c.open_in_browser(pb::DomJsonRequest { json }).await?;
            let mut v = json_of(r.into_inner(), "OpenInBrowser")?;
            v["link_only"] = link_only;
            Ok(Reply::OpenInBrowser(Box::new(v)))
        });
    }

    pub fn save_replay(&self, id: i64, request: Vec<u8>) {
        self.call("UpdateReplaySession", move |mut c| async move {
            let s = update_request(&mut c, id, request).await?;
            Ok(Reply::ReplaySaved(s))
        });
    }

    /// Give a session its own request options, or (`None`) return it to
    /// the project defaults.
    pub fn set_replay_options(&self, id: i64, settings: Option<pb::ReplaySettings>) {
        self.call("UpdateReplaySession", move |mut c| async move {
            let s = c
                .update_replay_session(pb::UpdateReplaySessionRequest {
                    session: id.to_string(),
                    reset_settings: settings.is_none(),
                    settings,
                    ..Default::default()
                })
                .await?
                .into_inner()
                .session
                .ok_or_else(|| ApiError::local("no session in reply"))?;
            Ok(Reply::ReplayOptions(s))
        });
    }

    pub fn set_replay_note(&self, id: i64, note: String) {
        self.call("UpdateReplaySession", move |mut c| async move {
            let s = c
                .update_replay_session(pb::UpdateReplaySessionRequest {
                    session: id.to_string(),
                    note: Some(note),
                    ..Default::default()
                })
                .await?
                .into_inner()
                .session
                .ok_or_else(|| ApiError::local("no session in reply"))?;
            Ok(Reply::ReplayNote(s))
        });
    }

    pub fn replay_defaults(&self) {
        self.call("GetReplayDefaults", |mut c| async move {
            let r = c
                .get_replay_defaults(pb::GetReplayDefaultsRequest {})
                .await?
                .into_inner();
            Ok(Reply::ReplayDefaults(r.settings.unwrap_or_default(), false))
        });
    }

    pub fn set_replay_defaults(&self, settings: pb::ReplaySettings) {
        self.call("SetReplayDefaults", move |mut c| async move {
            let r = c
                .set_replay_defaults(pb::SetReplayDefaultsRequest {
                    settings: Some(settings),
                })
                .await?
                .into_inner();
            Ok(Reply::ReplayDefaults(r.settings.unwrap_or_default(), true))
        });
    }

    pub fn delete_replay(&self, id: i64) {
        self.call("DeleteReplaySession", move |mut c| async move {
            c.delete_replay_session(pb::DeleteReplaySessionRequest {
                session: id.to_string(),
            })
            .await?;
            Ok(Reply::ReplayDeleted(id))
        });
    }

    /// Open a closed session again.
    pub fn reopen_replay(&self, id: i64) {
        self.call("ReopenReplaySession", move |mut c| async move {
            let r = c
                .reopen_replay_session(pb::ReopenReplaySessionRequest {
                    session: id.to_string(),
                })
                .await?
                .into_inner();
            Ok(Reply::ReplayCreated(r.session.unwrap_or_default()))
        });
    }

    /// Delete every closed session for good.
    pub fn forget_closed_replay(&self) {
        self.call("ForgetClosedReplaySessions", |mut c| async move {
            c.forget_closed_replay_sessions(pb::ForgetClosedReplaySessionsRequest {
                all: true,
                ..Default::default()
            })
            .await?;
            Ok(Reply::ReplayClosed(Vec::new()))
        });
    }

    /// Send a session's request. With `request`, save those bytes first,
    /// so what is sent is exactly what the editor shows.
    pub fn send_replay(
        &self,
        id: i64,
        request: Option<Vec<u8>>,
        update_content_length: bool,
        timeout_ms: u32,
    ) {
        self.send_replay_with(id, request, update_content_length, timeout_ms, None, false);
    }

    /// [`Self::send_replay`] with a session profile (jar, rules, macros),
    /// and with transform tags expanded when `transform` is set.
    pub fn send_replay_with(
        &self,
        id: i64,
        request: Option<Vec<u8>>,
        update_content_length: bool,
        timeout_ms: u32,
        session_profile: Option<String>,
        transform: bool,
    ) {
        self.call("SendReplay", move |mut c| async move {
            if let Some(req) = request {
                update_request(&mut c, id, req).await?;
            }
            let r = c
                .send_replay(pb::SendReplayRequest {
                    transform,
                    session: id.to_string(),
                    update_content_length,
                    timeout_ms,
                    max_bytes: crate::state::VIEW_BYTES,
                    session_profile,
                    settings: None,
                })
                .await?;
            Ok(Reply::ReplaySent(Box::new(r.into_inner())))
        });
    }

    /// Load a replay session's target and request into the Fuzzer.
    pub fn fuzz_base_from_session(&self, id: i64) {
        self.call("GetReplaySession", move |mut c| async move {
            let r = c
                .get_replay_session(pb::GetReplaySessionRequest {
                    session: id.to_string(),
                })
                .await?
                .into_inner();
            let s = r
                .session
                .ok_or_else(|| ApiError::local("no session in reply"))?;
            let t = s.target.unwrap_or_default();
            Ok(Reply::FuzzBase(Box::new(FuzzBase {
                label: format!("replay session {} (#{})", s.name, s.id),
                url: format!("{}://{}:{}", t.scheme, t.host, t.port),
                sni: t.sni,
                http_version: t.http_version,
                request: s.request,
            })))
        });
    }

    /// Highlight and/or comment flows (`None` leaves it, empty clears).
    pub fn mark_flows(&self, ids: Vec<i64>, highlight: Option<String>, comment: Option<String>) {
        self.call("MarkFlows", move |mut c| async move {
            c.mark_flows(pb::MarkFlowsRequest {
                ids: ids.clone(),
                highlight: highlight.clone(),
                comment: comment.clone(),
            })
            .await?;
            Ok(Reply::FlowsMarked(ids, highlight, comment))
        });
    }

    /// Read flows whole and copy them, one after the other, as `how`, their
    /// credentials hidden unless `credentials`.
    pub fn flow_copy(&self, ids: Vec<i64>, how: CopyAs, credentials: bool) {
        self.call("GetFlow", move |mut c| async move {
            if ids.len() > MAX_COPY_FLOWS {
                return Err(ApiError::local(format!(
                    "copy at most {MAX_COPY_FLOWS} flows at a time"
                )));
            }
            let decoded = matches!(how, CopyAs::Curl | CopyAs::Python | CopyAs::PowerShell);
            let mut parts = Vec::new();
            let mut hidden = pb::HiddenCredentials::default();
            for &id in &ids {
                let w = whole_flow(&mut c, id, decoded, credentials).await?;
                if let Some(h) = &w.hidden {
                    hidden.credentials += h.credentials;
                    hidden.notes.clone_from(&h.notes);
                }
                let joined = |(h, b): &(Vec<u8>, Vec<u8>)| {
                    String::from_utf8_lossy(&[h.as_slice(), b].concat()).into_owned()
                };
                parts.push(match how {
                    CopyAs::Curl => crate::export::curl_command(&w),
                    CopyAs::Python => crate::export::python_requests(&w),
                    CopyAs::PowerShell => crate::export::powershell(&w),
                    CopyAs::Request => joined(&w.request),
                    CopyAs::Response => match &w.response {
                        Some(r) => joined(r),
                        // Several flows: skip the ones without a response.
                        None if ids.len() > 1 => continue,
                        None => return Err(ApiError::local(format!("flow {id} has no response"))),
                    },
                });
            }
            let what = match ids.as_slice() {
                [id] => format!("copied #{id} as {}", how.label()),
                _ => format!("copied {} flows as {}", parts.len(), how.label()),
            };
            let what = what + &crate::app::hidden::said(Some(&hidden));
            let sep = match how {
                CopyAs::Request | CopyAs::Response => "\r\n\r\n",
                _ => "\n\n",
            };
            Ok(Reply::Copy(parts.join(sep), what))
        })
    }

    /// Write a flow (request, response, or both one after the other) to a
    /// file on this machine: the bytes as captured with `credentials`, else
    /// with those hidden.
    pub fn flow_save(
        &self,
        id: i64,
        path: PathBuf,
        request: bool,
        response: bool,
        credentials: bool,
    ) {
        self.call("GetFlow", move |mut c| async move {
            let w = whole_flow(&mut c, id, false, credentials).await?;
            let joined = |(h, b): &(Vec<u8>, Vec<u8>)| [h.as_slice(), b].concat();
            let mut bytes = Vec::new();
            if request {
                bytes = joined(&w.request);
            }
            if response {
                let r = w
                    .response
                    .as_ref()
                    .ok_or_else(|| ApiError::local(format!("flow {id} has no response")))?;
                if request {
                    bytes.extend_from_slice(b"\r\n");
                }
                bytes.extend_from_slice(&joined(r));
            }
            let (p, n) = (path.clone(), bytes.len());
            tokio::task::spawn_blocking(move || std::fs::write(&p, bytes))
                .await
                .map_err(|e| ApiError::local(e.to_string()))?
                .map_err(|e| ApiError::local(format!("{}: {e}", path.display())))?;
            Ok(Reply::Info(format!(
                "saved #{id} ({n} bytes) to {}{}",
                path.display(),
                crate::app::hidden::said(w.hidden.as_ref())
            )))
        });
    }

    /// Load a flow's target and request into the Fuzzer, as replay would
    /// (head and body as captured).
    pub fn fuzz_base_from_flow(&self, id: i64) {
        self.call("GetFlow", move |mut c| async move {
            let f = c
                .get_flow(pb::GetFlowRequest {
                    id,
                    max_bytes: 512 << 10,
                    offset: 0,
                    decoded: false,
                    hide_credentials: false,
                })
                .await?
                .into_inner()
                .flow
                .ok_or_else(|| ApiError::local("GetFlow returned no flow"))?;
            Ok(Reply::FuzzBase(Box::new(fuzz_base_of_flow(&f)?)))
        });
    }

    /// A WebSocket connection as the Fuzzer's base: the last client
    /// message's payload in the editor (marked), the connection as source.
    pub fn fuzz_ws_base_from_flow(&self, id: i64) {
        self.call("GetFlow", move |mut c| async move {
            let f = c
                .get_flow(pb::GetFlowRequest {
                    id,
                    max_bytes: 512 << 10,
                    offset: 0,
                    decoded: false,
                    hide_credentials: false,
                })
                .await?
                .into_inner()
                .flow
                .ok_or_else(|| ApiError::local("GetFlow returned no flow"))?;
            let messages = c
                .list_ws_messages(pb::ListWsMessagesRequest {
                    flow_id: id,
                    direction: "to_server".into(),
                    limit: 5000,
                    ..Default::default()
                })
                .await?
                .into_inner()
                .messages;
            Ok(Reply::FuzzBase(Box::new(fuzz_ws_base_of_flow(
                id, &f, &messages,
            )?)))
        });
    }

    pub fn start_fuzz(&self, req: pb::StartFuzzRequest) {
        self.call("StartFuzz", move |mut c| async move {
            let j = c.start_fuzz(req).await?.into_inner();
            Ok(Reply::JobStarted(Box::new(j)))
        });
    }

    pub fn start_race(&self, req: pb::StartRaceRequest) {
        self.call("StartRace", move |mut c| async move {
            let j = c.start_race(req).await?.into_inner();
            Ok(Reply::JobStarted(Box::new(j)))
        });
    }

    pub fn start_script_attack(&self, req: pb::StartScriptAttackRequest) {
        self.call("StartScriptAttack", move |mut c| async move {
            let j = c.start_script_attack(req).await?.into_inner();
            Ok(Reply::JobStarted(Box::new(j)))
        });
    }

    pub fn start_template_scan(&self, req: pb::StartTemplateScanRequest) {
        self.call("StartTemplateScan", move |mut c| async move {
            let j = c.start_template_scan(req).await?.into_inner();
            Ok(Reply::TemplateScan(Box::new(j)))
        });
    }

    pub fn start_active_scan(&self, req: pb::StartActiveScanRequest) {
        self.call("StartActiveScan", move |mut c| async move {
            let j = c.start_active_scan(req).await?.into_inner();
            Ok(Reply::ActiveScan(Box::new(j)))
        });
    }

    pub fn run_access_scan(&self, req: pb::RunAccessScanRequest) {
        self.call("RunAccessScan", move |mut c| async move {
            let r = c.run_access_scan(req).await?.into_inner();
            Ok(Reply::AccessScan(Box::new(access_matrix_identity(&r))))
        });
    }

    pub fn run_horizontal_scan(&self, req: pb::RunHorizontalScanRequest) {
        self.call("RunHorizontalScan", move |mut c| async move {
            let r = c.run_horizontal_scan(req).await?.into_inner();
            Ok(Reply::AccessScan(Box::new(access_matrix_horizontal(&r))))
        });
    }

    pub fn run_vertical_scan(&self, req: pb::RunVerticalScanRequest) {
        self.call("RunVerticalScan", move |mut c| async move {
            let r = c.run_vertical_scan(req).await?.into_inner();
            Ok(Reply::AccessScan(Box::new(access_matrix_vertical(&r))))
        });
    }

    pub fn active_rules(&self) {
        self.call("ListActiveRules", |mut c| async move {
            let r = c
                .list_active_rules(pb::ListActiveRulesRequest {})
                .await?
                .into_inner();
            let p = c
                .get_active_policy(pb::GetActivePolicyRequest {})
                .await?
                .into_inner();
            Ok(Reply::ActiveRules(r.rules, Box::new(p)))
        });
    }

    /// Start (or preview, with `dry_run`) a request-smuggling scan.
    pub fn start_smuggle_scan(&self, req: pb::StartSmuggleScanRequest) {
        self.call("StartSmuggleScan", move |mut c| async move {
            let j = c.start_smuggle_scan(req).await?.into_inner();
            Ok(Reply::SmuggleScan(Box::new(j)))
        });
    }

    /// Start (or preview, with `dry_run`) a file-upload scan.
    pub fn start_upload_scan(&self, req: pb::StartUploadScanRequest) {
        self.call("StartUploadScan", move |mut c| async move {
            let j = c.start_upload_scan(req).await?.into_inner();
            Ok(Reply::UploadScan(Box::new(j)))
        });
    }

    /// The file-upload scanner's techniques.
    pub fn upload_techniques(&self) {
        self.call("ListUploadTechniques", |mut c| async move {
            let r = c
                .list_upload_techniques(pb::ListUploadTechniquesRequest {})
                .await?
                .into_inner();
            Ok(Reply::UploadTechniques(r.techniques))
        });
    }

    /// Start (or preview, with `dry_run`) a DOM security scan.
    pub fn start_dom_scan(&self, req: pb::StartDomScanRequest) {
        self.call("StartDomScan", move |mut c| async move {
            let j = c.start_dom_scan(req).await?.into_inner();
            Ok(Reply::DomScan(Box::new(j)))
        });
    }

    /// The transform tag catalogue.
    pub fn transform_tags(&self) {
        self.call("ListTransformTags", |mut c| async move {
            let r = c
                .list_transform_tags(pb::ListTransformTagsRequest::default())
                .await?
                .into_inner();
            Ok(Reply::TransformTags(r.tags))
        });
    }

    /// Expand (or check) transform tags without sending anything. `seq`
    /// numbers the run so a late reply can be told from the current one.
    pub fn transform_expand(&self, seq: u64, req: pb::ExpandTransformRequest) {
        self.call("ExpandTransform", move |mut c| async move {
            let r = c.expand_transform(req).await?.into_inner();
            Ok(Reply::TransformExpanded(seq, Box::new(r)))
        });
    }

    pub fn smuggle_techniques(&self) {
        self.call("ListSmuggleTechniques", |mut c| async move {
            let r = c
                .list_smuggle_techniques(pb::ListSmuggleTechniquesRequest {})
                .await?
                .into_inner();
            Ok(Reply::SmuggleTechniques(r.techniques))
        });
    }

    /// Start (or preview, with `dry_run`) a Param Miner job.
    pub fn start_mine(&self, req: pb::StartMineRequest) {
        self.call("StartMine", move |mut c| async move {
            let j = c.start_mine(req).await?.into_inner();
            Ok(Reply::MineScan(Box::new(j)))
        });
    }

    /// The attack-surface inventory (the hidden inputs found).
    pub fn miner_inputs(&self, req: pb::ListMinerInputsRequest) {
        self.call("ListMinerInputs", move |mut c| async move {
            let r = c.list_miner_inputs(req).await?.into_inner();
            Ok(Reply::MinerInputs(r.inputs))
        });
    }

    /// The automatic miner's status and its endpoint queue, together.
    pub fn miner_queue(&self) {
        self.call("ListMinerQueue", |mut c| async move {
            let status = c
                .get_miner_auto(pb::GetMinerAutoRequest {})
                .await?
                .into_inner();
            let q = c
                .list_miner_queue(pb::ListMinerQueueRequest {
                    state: String::new(),
                    limit: 0,
                })
                .await?
                .into_inner();
            Ok(Reply::MinerQueue(Box::new(status), q.endpoints))
        });
    }

    /// Replace the automatic miner's settings (person-only, audited).
    pub fn set_miner_auto(&self, settings: pb::MinerAutoSettings) {
        self.call("SetMinerAuto", move |mut c| async move {
            let st = c.set_miner_auto(settings).await?.into_inner();
            Ok(Reply::MinerAutoSet(Box::new(st)))
        });
    }

    /// Forget the endpoints waiting to be mined (person-only, audited).
    /// The Highlighter's rules.
    pub fn intercept_rules(&self) {
        self.call("GetInterceptRules", |mut c| async move {
            let r = c
                .get_intercept_rules(pb::GetInterceptRulesRequest {})
                .await?
                .into_inner();
            Ok(Reply::InterceptRules(Box::new(r)))
        });
    }

    /// Replace the interception rule tables.
    pub fn set_intercept_rules(&self, rules: pb::InterceptRules) {
        self.call("SetInterceptRules", move |mut c| async move {
            let r = c.set_intercept_rules(rules).await?.into_inner();
            Ok(Reply::InterceptRules(Box::new(r)))
        });
    }

    pub fn highlight_rules(&self) {
        self.call("GetHighlightRules", |mut c| async move {
            let r = c
                .get_highlight_rules(pb::GetHighlightRulesRequest {})
                .await?
                .into_inner();
            Ok(Reply::HighlightRules(Box::new(r)))
        });
    }

    /// Replace the Highlighter's rules (agents may need approval; a person
    /// does not).
    pub fn set_highlight_rules(&self, rules: Vec<pb::HighlightRule>) {
        self.call("SetHighlightRules", move |mut c| async move {
            let r = c
                .set_highlight_rules(pb::SetHighlightRulesRequest { rules })
                .await?
                .into_inner();
            Ok(Reply::HighlightRules(Box::new(r)))
        });
    }

    /// Run rules (not saved) on one stored flow.
    pub fn test_highlight_rules(&self, rules: Vec<pb::HighlightRule>, flow_id: i64) {
        self.call("TestHighlightRules", move |mut c| async move {
            let r = c
                .test_highlight_rules(pb::TestHighlightRulesRequest { rules, flow_id })
                .await?
                .into_inner();
            Ok(Reply::HighlightTest(Box::new(r)))
        });
    }

    /// Extracted values; `req.flow_id` set for one flow's.
    pub fn list_extracts(&self, req: pb::ListExtractsRequest) {
        self.call("ListExtracts", move |mut c| async move {
            let flow = req.flow_id;
            let r = c.list_extracts(req).await?.into_inner();
            Ok(Reply::Extracts(flow, r.values))
        });
    }

    /// Run the current rules over every stored flow again (a passive
    /// rescan from the start, in batches).
    pub fn apply_highlight(&self) {
        self.call("RescanPassive", |mut c| async move {
            let (mut done, mut new, mut restart) = (0, 0, true);
            loop {
                let r = c
                    .rescan_passive(pb::RescanPassiveRequest {
                        batch: 2000,
                        restart,
                    })
                    .await?
                    .into_inner();
                restart = false;
                done += r.processed;
                new += r.new_findings;
                if r.remaining == 0 || r.processed == 0 {
                    break;
                }
            }
            Ok(Reply::HighlightApplied(done, new))
        });
    }

    pub fn clear_miner_queue(&self) {
        self.call("ClearMinerQueue", |mut c| async move {
            let r = c
                .clear_miner_queue(pb::ClearMinerQueueRequest {})
                .await?
                .into_inner();
            Ok(Reply::MinerQueueCleared(r.removed))
        });
    }

    pub fn list_jobs(&self) {
        self.call("ListJobs", |mut c| async move {
            let r = c
                .list_jobs(pb::ListJobsRequest {
                    limit: JOBS_PAGE,
                    before_id: None,
                })
                .await?;
            Ok(Reply::Jobs(r.into_inner().jobs))
        });
    }

    /// The page of jobs older than `before` (an id), for the Dashboard's
    /// "Load older jobs".
    pub fn list_older_jobs(&self, before: i64) {
        self.call("ListJobs", move |mut c| async move {
            let r = c
                .list_jobs(pb::ListJobsRequest {
                    limit: JOBS_PAGE,
                    before_id: Some(before),
                })
                .await?;
            Ok(Reply::OlderJobs(r.into_inner().jobs))
        });
    }

    pub fn get_job(&self, id: i64) {
        self.call("GetJob", move |mut c| async move {
            let j = c.get_job(pb::GetJobRequest { id }).await?.into_inner();
            Ok(Reply::Job(Box::new(j)))
        });
    }

    /// "pause", "resume" or "cancel".
    pub fn control_job(&self, id: i64, op: &'static str) {
        self.call("ControlJob", move |mut c| async move {
            let j = c
                .control_job(pb::ControlJobRequest { id, op: op.into() })
                .await?
                .into_inner();
            Ok(Reply::Job(Box::new(j)))
        });
    }

    /// Continue an ended fuzz job: send only what it never tested.
    pub fn continue_fuzz(&self, id: i64) {
        self.call("ContinueFuzz", move |mut c| async move {
            let j = c
                .continue_fuzz(pb::ContinueFuzzRequest { id })
                .await?
                .into_inner();
            Ok(Reply::Job(Box::new(j)))
        });
    }

    /// Remove finished jobs and their results: `ids`, or every finished
    /// job with `all`.
    pub fn delete_jobs(&self, ids: Vec<i64>, all: bool) {
        self.call("DeleteJobs", move |mut c| async move {
            let r = c
                .delete_jobs(pb::DeleteJobsRequest { ids, all })
                .await?
                .into_inner();
            Ok(Reply::JobsDeleted(r))
        });
    }

    /// The newest flow a flow query selects (a site map node's), as the
    /// Fuzzer's base request.
    pub fn fuzz_base_from_query(&self, query: String) {
        self.call("QueryFlows", move |mut c| async move {
            let newest = c
                .query_flows(pb::QueryFlowsRequest {
                    query,
                    limit: 1,
                    ..Default::default()
                })
                .await?
                .into_inner()
                .flows
                .into_iter()
                .next()
                .ok_or_else(|| ApiError::local("no recorded request under this node"))?;
            let f = c
                .get_flow(pb::GetFlowRequest {
                    id: newest.id,
                    max_bytes: 512 << 10,
                    offset: 0,
                    decoded: false,
                    hide_credentials: false,
                })
                .await?
                .into_inner()
                .flow
                .ok_or_else(|| ApiError::local("GetFlow returned no flow"))?;
            Ok(Reply::FuzzBase(Box::new(fuzz_base_of_flow(&f)?)))
        });
    }

    pub fn start_crawl(&self, req: pb::StartCrawlRequest) {
        self.call("StartCrawl", move |mut c| async move {
            let j = c.start_crawl(req).await?.into_inner();
            Ok(Reply::CrawlStarted(Box::new(j)))
        });
    }

    /// A browser crawl's plan (dry run) or the started one; the reply is
    /// the crawler's.
    pub fn start_browser_crawl(&self, req: pb::StartBrowserCrawlRequest) {
        self.call("StartBrowserCrawl", move |mut c| async move {
            let j = c.start_browser_crawl(req).await?.into_inner();
            Ok(Reply::CrawlStarted(Box::new(j)))
        });
    }

    pub fn browser_crawl_settings(&self) {
        self.call("GetBrowserCrawlSettings", |mut c| async move {
            let r = c
                .get_browser_crawl_settings(pb::GetBrowserCrawlSettingsRequest {})
                .await?
                .into_inner();
            Ok(Reply::BrowserCrawlSettings(r))
        });
    }

    /// Replace the do-not-click list (`None`: back to the defaults).
    pub fn set_browser_crawl_settings(&self, words: Option<Vec<String>>) {
        self.call("SetBrowserCrawlSettings", move |mut c| async move {
            let r = c
                .set_browser_crawl_settings(pb::SetBrowserCrawlSettingsRequest {
                    reset: words.is_none(),
                    do_not_click: words.unwrap_or_default(),
                })
                .await?
                .into_inner();
            Ok(Reply::BrowserCrawlSettings(r))
        });
    }

    /// The crawl jobs (links and browser) among the recent jobs.
    pub fn list_crawl_jobs(&self) {
        self.call("ListCrawlJobs", |mut c| async move {
            let r = c
                .list_jobs(pb::ListJobsRequest {
                    limit: JOBS_PAGE,
                    before_id: None,
                })
                .await?;
            let jobs = r
                .into_inner()
                .jobs
                .into_iter()
                .filter(|j| j.kind == "crawl" || j.kind == "browser_crawl")
                .collect();
            Ok(Reply::CrawlJobs(jobs))
        });
    }

    pub fn get_crawl_job(&self, id: i64) {
        self.call("GetCrawlJob", move |mut c| async move {
            let j = c.get_job(pb::GetJobRequest { id }).await?.into_inner();
            Ok(Reply::CrawlJob(Box::new(j)))
        });
    }

    /// "pause", "resume" or "cancel" a crawl.
    pub fn control_crawl(&self, id: i64, op: &'static str) {
        self.call("ControlCrawl", move |mut c| async move {
            let j = c
                .control_job(pb::ControlJobRequest { id, op: op.into() })
                .await?
                .into_inner();
            Ok(Reply::CrawlJob(Box::new(j)))
        });
    }

    /// Up to `limit` pages of a crawl, in the order they were fetched.
    pub fn crawl_pages(&self, job_id: i64, limit: u32) {
        self.call("CrawlPages", move |mut c| async move {
            let r = c
                .list_job_results(pb::ListJobResultsRequest {
                    job_id,
                    limit,
                    ..Default::default()
                })
                .await?
                .into_inner();
            Ok(Reply::CrawlPages(job_id, r))
        });
    }

    pub fn start_discovery(&self, req: pb::StartDiscoveryRequest) {
        self.call("StartDiscovery", move |mut c| async move {
            let j = c.start_discovery(req).await?.into_inner();
            Ok(Reply::DiscoverStarted(Box::new(j)))
        });
    }

    /// Where the daemon finds SecLists, and its lists.
    pub fn wordlist_settings(&self) {
        self.call("GetWordlistSettings", |mut c| async move {
            let r = c
                .get_wordlist_settings(pb::GetWordlistSettingsRequest {})
                .await?
                .into_inner();
            Ok(Reply::Wordlists(Box::new(r)))
        });
    }

    /// The content discovery jobs among the recent jobs.
    pub fn list_discover_jobs(&self) {
        self.call("ListDiscoverJobs", |mut c| async move {
            let r = c
                .list_jobs(pb::ListJobsRequest {
                    limit: JOBS_PAGE,
                    before_id: None,
                })
                .await?;
            let jobs = r
                .into_inner()
                .jobs
                .into_iter()
                .filter(|j| j.kind == "discover")
                .collect();
            Ok(Reply::DiscoverJobs(jobs))
        });
    }

    pub fn get_discover_job(&self, id: i64) {
        self.call("GetDiscoverJob", move |mut c| async move {
            let j = c.get_job(pb::GetJobRequest { id }).await?.into_inner();
            Ok(Reply::DiscoverJob(Box::new(j)))
        });
    }

    /// "pause", "resume" or "cancel" a discovery.
    pub fn control_discover(&self, id: i64, op: &'static str) {
        self.call("ControlDiscover", move |mut c| async move {
            let j = c
                .control_job(pb::ControlJobRequest { id, op: op.into() })
                .await?
                .into_inner();
            Ok(Reply::DiscoverJob(Box::new(j)))
        });
    }

    /// Up to `limit` hits of a discovery, in the order found.
    pub fn discover_hits(&self, job_id: i64, limit: u32) {
        self.call("DiscoverHits", move |mut c| async move {
            let r = c
                .list_job_results(pb::ListJobResultsRequest {
                    job_id,
                    limit,
                    ..Default::default()
                })
                .await?
                .into_inner();
            Ok(Reply::DiscoverHits(job_id, r))
        });
    }

    pub fn start_sequencer(&self, req: pb::StartSequencerCaptureRequest) {
        self.call("StartSequencerCapture", move |mut c| async move {
            let j = c.start_sequencer_capture(req).await?.into_inner();
            Ok(Reply::SeqStarted(Box::new(j)))
        });
    }

    /// The sequencer captures among the recent jobs.
    pub fn list_sequencer_jobs(&self) {
        self.call("ListSequencerJobs", |mut c| async move {
            let r = c
                .list_jobs(pb::ListJobsRequest {
                    limit: JOBS_PAGE,
                    before_id: None,
                })
                .await?;
            let jobs = r
                .into_inner()
                .jobs
                .into_iter()
                .filter(|j| j.kind == "sequencer")
                .collect();
            Ok(Reply::SeqJobs(jobs))
        });
    }

    pub fn get_sequencer_job(&self, id: i64) {
        self.call("GetSequencerJob", move |mut c| async move {
            let j = c.get_job(pb::GetJobRequest { id }).await?.into_inner();
            Ok(Reply::SeqJob(Box::new(j)))
        });
    }

    /// "pause", "resume" or "cancel" a capture.
    pub fn control_sequencer(&self, id: i64, op: &'static str) {
        self.call("ControlSequencer", move |mut c| async move {
            let j = c
                .control_job(pb::ControlJobRequest { id, op: op.into() })
                .await?
                .into_inner();
            Ok(Reply::SeqJob(Box::new(j)))
        });
    }

    /// The first `limit` tokens of a capture, in the order sent.
    pub fn sequencer_tokens(&self, job_id: i64, limit: u32) {
        self.call("SequencerTokens", move |mut c| async move {
            let r = c
                .list_job_results(pb::ListJobResultsRequest {
                    job_id,
                    limit,
                    ..Default::default()
                })
                .await?
                .into_inner();
            let tokens = r
                .results
                .into_iter()
                .filter_map(|x| x.payloads.into_iter().next().and_then(|p| p.value))
                .collect();
            Ok(Reply::SeqTokens(job_id, tokens))
        });
    }

    /// Analyse a capture's tokens (`job_id`) or the tokens given.
    pub fn analyze_tokens(&self, job_id: Option<i64>, tokens: Vec<String>) {
        self.call("AnalyzeTokens", move |mut c| async move {
            let r = c
                .analyze_tokens(pb::AnalyzeTokensRequest { tokens, job_id })
                .await?
                .into_inner();
            let a: oxytalon_sequencer::Analysis = serde_json::from_str(&r.analysis_json)
                .map_err(|e| ApiError::local(format!("analysis: {e}")))?;
            Ok(Reply::SeqAnalysis(job_id, Box::new(a)))
        });
    }

    /// A flow to capture from: its target and the cookies its response sets.
    pub fn sequencer_flow(&self, id: i64) {
        self.call("SequencerFlow", move |mut c| async move {
            let f = c
                .get_flow(pb::GetFlowRequest {
                    id,
                    max_bytes: 64 * 1024,
                    offset: 0,
                    decoded: false,
                    hide_credentials: false,
                })
                .await?
                .into_inner()
                .flow
                .ok_or_else(|| ApiError::local("GetFlow returned no flow"))?;
            let head = f
                .response
                .as_ref()
                .and_then(|m| m.head.as_ref())
                .map(|p| p.data.clone())
                .unwrap_or_default();
            let target = format!(
                "{} {}://{}:{}{}",
                f.method, f.scheme, f.host, f.port, f.path
            );
            Ok(Reply::SeqFlow(
                id,
                target,
                oxytalon_sequencer::cookie_names(&head),
            ))
        });
    }

    /// Group a job's responses by kind.
    pub fn cluster_job(&self, job_id: i64, similarity: f64) {
        self.call("ClusterJobResults", move |mut c| async move {
            let r = c
                .cluster_job_results(pb::ClusterJobResultsRequest {
                    job_id,
                    similarity,
                    reference: None,
                    options: None,
                })
                .await?
                .into_inner();
            let v: serde_json::Value = serde_json::from_str(&r.clusters_json)
                .map_err(|e| ApiError::local(format!("clusters: {e}")))?;
            Ok(Reply::FuzzClusters(job_id, Box::new(v)))
        });
    }

    pub fn oast_status(&self) {
        self.call("OastStatus", |mut c| async move {
            let r = c
                .oast_status(pb::OastStatusRequest { sample: false })
                .await?
                .into_inner();
            Ok(Reply::OastStatus(Box::new(r)))
        });
    }

    pub fn configure_oast(&self, req: pb::ConfigureOastRequest) {
        self.call("ConfigureOast", move |mut c| async move {
            let r = c.configure_oast(req).await?.into_inner();
            Ok(Reply::OastConfigured(r))
        });
    }

    pub fn oast_new_payload(&self, req: pb::OastNewPayloadRequest) {
        self.call("OastNewPayload", move |mut c| async move {
            let r = c.oast_new_payload(req).await?.into_inner();
            let v: serde_json::Value = serde_json::from_str(&r.payload_json)
                .map_err(|e| ApiError::local(format!("payload: {e}")))?;
            Ok(Reply::OastMinted(Box::new(v)))
        });
    }

    /// A new callback payload for the message editor that asked for it.
    pub fn oast_mint(
        &self,
        req: pb::OastNewPayloadRequest,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = c.oast_new_payload(req).await?.into_inner();
            serde_json::from_str(&r.payload_json).map_err(|e| Status::internal(e.to_string()))
        })
    }

    pub fn oast_payloads(&self, limit: u32) {
        self.call("OastListPayloads", move |mut c| async move {
            let r = c
                .oast_list_payloads(pb::OastListPayloadsRequest {
                    limit,
                    ..Default::default()
                })
                .await?
                .into_inner();
            let v: Vec<serde_json::Value> = serde_json::from_str(&r.payloads_json)
                .map_err(|e| ApiError::local(format!("payloads: {e}")))?;
            Ok(Reply::OastPayloads(v))
        });
    }

    pub fn oast_interactions(&self, after_id: Option<i64>, limit: u32) {
        self.call("OastListInteractions", move |mut c| async move {
            let r = c
                .oast_list_interactions(pb::OastListInteractionsRequest {
                    after_id,
                    limit,
                    ..Default::default()
                })
                .await?
                .into_inner();
            let v: Vec<serde_json::Value> = serde_json::from_str(&r.interactions_json)
                .map_err(|e| ApiError::local(format!("interactions: {e}")))?;
            Ok(Reply::OastInteractions(after_id, v))
        });
    }

    /// Organizer items an OrganizerFilter (JSON) selects.
    pub fn organizer_list(&self, seq: u64, filter: serde_json::Value) {
        self.call("OrganizerList", move |mut c| async move {
            let r = c
                .organizer_list(pb::OrganizerListRequest {
                    filter_json: filter.to_string(),
                })
                .await?
                .into_inner();
            let v: Vec<serde_json::Value> = serde_json::from_str(&r.json)
                .map_err(|e| ApiError::local(format!("items: {e}")))?;
            Ok(Reply::OrgList(seq, v))
        });
    }

    pub fn organizer_overview(&self) {
        self.call("OrganizerOverview", |mut c| async move {
            let r = c
                .organizer_overview(pb::OrganizerOverviewRequest {})
                .await?
                .into_inner();
            Ok(Reply::OrgOverview(Box::new(org_json(&r.json, "overview")?)))
        });
    }

    pub fn organizer_get(&self, id: i64) {
        self.call("OrganizerGet", move |mut c| async move {
            let r = c
                .organizer_get(pb::OrganizerGetRequest { id })
                .await?
                .into_inner();
            Ok(Reply::OrgItem(Box::new(org_json(&r.json, "item")?)))
        });
    }

    /// Save a flow, finding or job result (NewOrganizerItem as JSON).
    pub fn organizer_save(&self, item: serde_json::Value) {
        self.call("OrganizerSave", move |mut c| async move {
            let r = c
                .organizer_save(pb::OrganizerSaveRequest {
                    item_json: item.to_string(),
                })
                .await?
                .into_inner();
            Ok(Reply::OrgSaved(Box::new(org_json(&r.json, "saved")?)))
        });
    }

    /// Change item `id` (OrganizerChange as JSON).
    pub fn organizer_update(&self, id: i64, change: serde_json::Value) {
        self.call("OrganizerUpdate", move |mut c| async move {
            c.organizer_update(pb::OrganizerUpdateRequest {
                id,
                change_json: change.to_string(),
            })
            .await?;
            Ok(Reply::OrgChanged(format!("Organizer item {id} changed")))
        });
    }

    /// Change a collection (CollectionChange as JSON).
    pub fn organizer_collection(&self, change: serde_json::Value) {
        self.call("OrganizerCollection", move |mut c| async move {
            let r = c
                .organizer_collection(pb::OrganizerCollectionRequest {
                    change_json: change.to_string(),
                })
                .await?
                .into_inner();
            let v = org_json(&r.json, "collection")?;
            Ok(Reply::OrgChanged(format!(
                "Organizer collection {} changed",
                v["name"].as_str().unwrap_or("")
            )))
        });
    }

    /// Delete an item, or (with `collection`) a collection.
    pub fn organizer_delete(&self, id: Option<i64>, collection: Option<String>) {
        self.call("OrganizerDelete", move |mut c| async move {
            let what = match (&id, &collection) {
                (Some(id), _) => format!("Organizer item {id} deleted"),
                (_, Some(n)) => format!("Organizer collection {n} deleted (its items stay)"),
                _ => String::new(),
            };
            c.organizer_delete(pb::OrganizerDeleteRequest { id, collection })
                .await?;
            Ok(Reply::OrgChanged(what))
        });
    }

    /// Compare the flows of items with the Comparer (the first is the baseline).
    pub fn organizer_compare(&self, items: Vec<i64>) {
        self.call("OrganizerCompare", move |mut c| async move {
            let r = c
                .organizer_compare(pb::OrganizerCompareRequest {
                    items,
                    options: None,
                })
                .await?
                .into_inner();
            Ok(Reply::Compared(Box::new(compare_report(&r)?)))
        });
    }

    /// Export what an ExportSpec (JSON) selects to `path`, a file on the
    /// app's machine.
    pub fn organizer_export(&self, spec: serde_json::Value, path: PathBuf) {
        self.call("OrganizerExport", move |mut c| async move {
            let r = c
                .organizer_export(pb::OrganizerExportRequest {
                    spec_json: spec.to_string(),
                })
                .await?
                .into_inner();
            let p = path.clone();
            let content = r.content;
            tokio::task::spawn_blocking(move || std::fs::write(&p, content))
                .await
                .map_err(|e| ApiError::local(e.to_string()))?
                .map_err(|e| ApiError::local(format!("{}: {e}", path.display())))?;
            Ok(Reply::Info(format!(
                "exported {} Organizer item(s) to {}{}",
                r.items,
                path.display(),
                crate::app::hidden::said(r.hidden.as_ref())
            )))
        });
    }

    /// The modules the daemon runs with (tabs and context actions).
    pub fn get_modules(&self) {
        self.call("GetModules", move |mut c| async move {
            let r = c.get_modules(pb::GetModulesRequest {}).await?.into_inner();
            Ok(Reply::Modules(r.modules))
        });
    }

    /// Switch a module on or off; the daemon's `ModulesChanged` event
    /// brings the new list, and the list is read again here too.
    pub fn set_module_enabled(&self, id: String, enabled: bool) {
        self.call("SetModuleEnabled", move |mut c| async move {
            c.set_module_enabled(pb::SetModuleEnabledRequest { id, enabled })
                .await?;
            let r = c.get_modules(pb::GetModulesRequest {}).await?.into_inner();
            Ok(Reply::Modules(r.modules))
        });
    }

    pub fn get_module_loadable(&self) {
        self.call("GetModuleLoadable", move |mut c| async move {
            let r = c
                .get_module_loadable(pb::GetModuleLoadableRequest {})
                .await?
                .into_inner();
            Ok(Reply::ModuleLoadable(r))
        });
    }

    pub fn set_module_loadable(&self, next: pb::ModuleLoadable) {
        self.call("SetModuleLoadable", move |mut c| async move {
            let r = c.set_module_loadable(next).await?.into_inner();
            Ok(Reply::ModuleLoadable(r))
        });
    }

    pub fn get_network_settings(&self) {
        self.call("GetNetworkSettings", move |mut c| async move {
            let r = c
                .get_network_settings(pb::GetNetworkSettingsRequest {})
                .await?
                .into_inner();
            Ok(Reply::Network(r))
        });
    }

    pub fn set_host_overrides(&self, hosts: Vec<pb::HostOverride>) {
        self.call("SetHostOverrides", move |mut c| async move {
            let r = c
                .set_host_overrides(pb::SetHostOverridesRequest { hosts })
                .await?
                .into_inner();
            Ok(Reply::Network(r))
        });
    }

    pub fn set_upstream_proxies(&self, rules: Vec<pb::UpstreamRule>) {
        self.call("SetUpstreamProxies", move |mut c| async move {
            let r = c
                .set_upstream_proxies(pb::SetUpstreamProxiesRequest { rules })
                .await?
                .into_inner();
            Ok(Reply::Network(r))
        });
    }

    pub fn set_tls_passthrough(&self, rules: Vec<String>) {
        self.call("SetTlsPassthrough", move |mut c| async move {
            let r = c
                .set_tls_passthrough(pb::SetTlsPassthroughRequest { rules })
                .await?
                .into_inner();
            Ok(Reply::Network(r))
        });
    }

    /// Read the PEM files on this machine and add the certificate.
    pub fn add_client_certificate(&self, host: String, cert: PathBuf, key: Option<PathBuf>) {
        self.call("AddClientCertificate", move |mut c| async move {
            let read = |p: &PathBuf| -> Result<String, ApiError> {
                if std::fs::metadata(p).map(|m| m.len()).unwrap_or(0) > 64 * 1024 {
                    return Err(ApiError::local(format!(
                        "{}: larger than 64 KiB, not a PEM certificate or key",
                        p.display()
                    )));
                }
                std::fs::read_to_string(p)
                    .map_err(|e| ApiError::local(format!("{}: {e}", p.display())))
            };
            let cert_pem = read(&cert)?;
            let key_pem = match &key {
                Some(k) => read(k)?,
                None => cert_pem.clone(),
            };
            let r = c
                .add_client_certificate(pb::AddClientCertificateRequest {
                    host,
                    cert_pem,
                    key_pem,
                })
                .await?
                .into_inner();
            Ok(Reply::Network(r))
        });
    }

    pub fn remove_client_certificate(&self, host: String) {
        self.call("RemoveClientCertificate", move |mut c| async move {
            let r = c
                .remove_client_certificate(pb::RemoveClientCertificateRequest { host })
                .await?
                .into_inner();
            Ok(Reply::Network(r))
        });
    }

    pub fn list_extensions(&self) {
        self.call("ListExtensions", move |mut c| async move {
            let r = c
                .list_extensions(pb::ListExtensionsRequest {})
                .await?
                .into_inner();
            Ok(Reply::Extensions(r.extensions))
        });
    }

    /// Read a bundle (from a directory on this machine, or one read before)
    /// and ask the daemon what installing it would do. The bundle comes back
    /// with the answer, so what a person then installs is what they were
    /// shown, whatever happened to the files since.
    pub fn review_extension(
        &self,
        source: BundleSource,
    ) -> Receiver<Result<(ExtensionBundle, serde_json::Value), String>> {
        self.polled(move |mut c| async move {
            let bundle = match source {
                BundleSource::Directory(dir) => {
                    read_bundle(&dir).map_err(|e| Status::failed_precondition(e.message))?
                }
                BundleSource::Read(b) => b,
            };
            let r = c.review_extension(bundle.request()).await?.into_inner();
            let v = serde_json::from_str(&r.json).map_err(|e| Status::internal(e.to_string()))?;
            Ok((bundle, v))
        })
    }

    /// Install or update from a reviewed bundle. `confirm` is the review's
    /// confirmation the person gave (`publisher_change` or `downgrade`).
    pub fn install_extension(
        &self,
        bundle: ExtensionBundle,
        grant: bool,
        confirm: Option<String>,
    ) -> Receiver<Result<pb::ExtensionInfo, String>> {
        self.polled(move |mut c| async move {
            let request = pb::InstallExtensionRequest {
                grant,
                accept_publisher_change: confirm.as_deref() == Some("publisher_change"),
                allow_downgrade: confirm.as_deref() == Some("downgrade"),
                ..bundle.request()
            };
            Ok(c.install_extension(request).await?.into_inner())
        })
    }

    /// The trusted extension publishers, after the change asked for.
    pub fn extension_publishers(
        &self,
        call: PublisherCall,
    ) -> Receiver<Result<Vec<pb::ExtensionPublisher>, String>> {
        self.polled(move |mut c| async move {
            let r = match call {
                PublisherCall::List => {
                    c.list_extension_publishers(pb::ListExtensionPublishersRequest {})
                        .await?
                }
                PublisherCall::Trust { name, key } => {
                    c.trust_extension_publisher(pb::TrustExtensionPublisherRequest { name, key })
                        .await?
                }
                PublisherCall::Remove(publisher) => {
                    c.remove_extension_publisher(pb::RemoveExtensionPublisherRequest { publisher })
                        .await?
                }
            };
            Ok(r.into_inner().publishers)
        })
    }

    pub fn grant_extension(&self, id: String, granted: Vec<String>) {
        self.call("GrantExtension", move |mut c| async move {
            c.grant_extension(pb::GrantExtensionRequest { id, granted })
                .await?;
            let r = c
                .list_extensions(pb::ListExtensionsRequest {})
                .await?
                .into_inner();
            Ok(Reply::Extensions(r.extensions))
        });
    }

    pub fn set_extension_enabled(&self, id: String, enabled: bool) {
        self.call("SetExtensionEnabled", move |mut c| async move {
            c.set_extension_enabled(pb::SetExtensionEnabledRequest { id, enabled })
                .await?;
            let r = c
                .list_extensions(pb::ListExtensionsRequest {})
                .await?
                .into_inner();
            Ok(Reply::Extensions(r.extensions))
        });
    }

    pub fn uninstall_extension(&self, id: String, purge: bool) {
        self.call("UninstallExtension", move |mut c| async move {
            c.uninstall_extension(pb::UninstallExtensionRequest { id, purge })
                .await?;
            let r = c
                .list_extensions(pb::ListExtensionsRequest {})
                .await?
                .into_inner();
            Ok(Reply::Extensions(r.extensions))
        });
    }

    pub fn run_extension_command(&self, id: String, command: String, params: String) {
        self.call("RunExtensionCommand", move |mut c| async move {
            let r = c
                .run_extension_command(pb::RunExtensionCommandRequest {
                    id,
                    command,
                    params,
                })
                .await?
                .into_inner();
            Ok(Reply::ExtensionCommand(r))
        });
    }

    /// Run a Decoder transform step: the extension command `command` with
    /// `params` ({"input": "<base64>"}). The reply carries the step's `seq`
    /// and the decoded output bytes, or the error. Output is read from the
    /// command's JSON: `{"output": "<base64>"}` or `{"text": "<utf-8>"}`.
    pub fn run_decoder_transform(&self, seq: u64, id: String, command: String, params: String) {
        self.call("RunExtensionCommand", move |mut c| async move {
            let r = c
                .run_extension_command(pb::RunExtensionCommandRequest {
                    id,
                    command,
                    params,
                })
                .await?
                .into_inner();
            let result = decoder_transform_output(&r);
            Ok(Reply::DecoderTransform(seq, result))
        });
    }

    /// Fill one extension cell: a History column (`key.flow` set) or a
    /// status item. The reply carries the same key, so the caller stores the
    /// text against the row (or the item) it asked for. An RPC error becomes
    /// the cell's error, not a global one, so one unloaded extension does not
    /// disturb the view.
    pub fn fill_ext_cell(&self, key: ExtCellKey) {
        let (id, name, flow_id) = (key.ext.clone(), key.name.clone(), key.flow.unwrap_or(0));
        self.call("FillExtensionCell", move |mut c| async move {
            let r = c
                .fill_extension_cell(pb::FillExtensionCellRequest { id, name, flow_id })
                .await;
            let result = match r {
                Ok(r) => Ok(r.into_inner().text),
                Err(e) => Err(e.message().to_string()),
            };
            Ok(Reply::ExtCell(key, result))
        });
    }

    /// Run an extension's context action (a command on a target), its result
    /// shown in a modal rather than the Extensions section.
    pub fn run_ext_action(&self, id: String, command: String, params: String) {
        self.call("RunExtensionCommand", move |mut c| async move {
            let r = c
                .run_extension_command(pb::RunExtensionCommandRequest {
                    id,
                    command,
                    params,
                })
                .await?
                .into_inner();
            Ok(Reply::ExtAction(r))
        });
    }

    /// Render an extension view, after running a button's command when
    /// `run` names one (extension id, command, params). The command's
    /// result goes into the render's context. Errors come back in the
    /// reply, so the view shows them in place.
    pub fn render_ext_view(
        &self,
        key: String,
        mut req: pb::RenderExtensionViewRequest,
        run: Option<(String, String)>,
    ) {
        self.call("RenderExtensionView", move |mut c| async move {
            let mut ran = None;
            if let Some((command, params)) = run {
                let r = c
                    .run_extension_command(pb::RunExtensionCommandRequest {
                        id: req.id.clone(),
                        command: command.clone(),
                        params,
                    })
                    .await;
                let result = match r {
                    Ok(r) => {
                        let r = r.into_inner();
                        let output = serde_json::from_str::<serde_json::Value>(&r.output)
                            .unwrap_or(serde_json::Value::String(r.output.clone()));
                        let v = if r.error.is_empty() {
                            serde_json::json!({"command": command, "ok": true, "output": output})
                        } else {
                            serde_json::json!({"command": command, "ok": false, "error": r.error})
                        };
                        ran = Some(r);
                        v
                    }
                    Err(e) => {
                        let e = ApiError::from_status(&e);
                        serde_json::json!({"command": command, "ok": false,
                                           "error": e.to_string(), "code": e.code})
                    }
                };
                req.result_json = result.to_string();
            }
            let rendered = c
                .render_extension_view(req.clone())
                .await
                .map(|r| r.into_inner())
                .map_err(|e| ApiError::from_status(&e));
            Ok(Reply::ExtView(Box::new(ExtViewReply {
                key,
                request: req,
                rendered,
                ran,
            })))
        });
    }

    /// The extension message views that apply to flow `id`.
    pub fn ext_flow_views(&self, id: i64) {
        self.call("ExtensionViewsForFlow", move |mut c| async move {
            let r = c
                .extension_views_for_flow(pb::ExtensionViewsForFlowRequest { flow_id: id })
                .await?
                .into_inner();
            Ok(Reply::ExtFlowViews(id, r.views))
        });
    }

    /// The extension finding views that apply to finding `id`.
    pub fn ext_finding_views(&self, id: i64) {
        self.call("ExtensionViewsForFinding", move |mut c| async move {
            let r = c
                .extension_views_for_finding(pb::ExtensionViewsForFindingRequest { finding_id: id })
                .await?
                .into_inner();
            Ok(Reply::ExtFindingViews(id, r.views))
        });
    }

    pub fn extension_log(&self, id: String) {
        self.call("ExtensionLog", move |mut c| async move {
            let r = c
                .extension_log(pb::ExtensionLogRequest {
                    id: id.clone(),
                    limit: 200,
                })
                .await?
                .into_inner();
            Ok(Reply::ExtensionLog(id, r.lines))
        });
    }

    pub fn workflow_list(&self) {
        self.call("WorkflowList", move |mut c| async move {
            let r = c
                .workflow_list(pb::WorkflowListRequest {})
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::List(json_list(json_of(
                r,
                "workflows",
            )?))))
        });
    }

    /// The workflows a right-click menu may offer (every menu; the UI
    /// filters by target). `on` empty means all.
    pub fn workflow_menu(&self) {
        self.call("WorkflowMenu", move |mut c| async move {
            let r = c
                .workflow_menu(pb::WorkflowMenuRequest { on: String::new() })
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Menu(json_list(json_of(
                r, "entries",
            )?))))
        });
    }

    /// Check a definition (JSON text) without saving it.
    pub fn workflow_check(&self, definition_json: String) {
        self.call("WorkflowCheck", move |mut c| async move {
            let r = c
                .workflow_check(pb::WorkflowSaveRequest { definition_json })
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Checked(Box::new(json_of(
                r, "check",
            )?))))
        });
    }

    /// Check and save a definition (JSON text).
    pub fn workflow_save(&self, definition_json: String) {
        self.call("WorkflowSave", move |mut c| async move {
            let r = c
                .workflow_save(pb::WorkflowSaveRequest { definition_json })
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Saved(Box::new(json_of(
                r, "save",
            )?))))
        });
    }

    /// List the built-in starter workflows.
    pub fn workflow_builtins(&self) {
        self.call("WorkflowBuiltins", move |mut c| async move {
            let r = c
                .workflow_builtins(pb::WorkflowListRequest {})
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Builtins(json_list(
                json_of(r, "builtins")?,
            ))))
        });
    }

    /// The typed data-port catalogue and type lattice (for the graph
    /// editor's data ports and its client-side type check).
    pub fn workflow_ports(&self) {
        self.call("WorkflowPorts", move |mut c| async move {
            let r = c
                .workflow_ports(pb::WorkflowListRequest {})
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Ports(Box::new(json_of(
                r, "ports",
            )?))))
        });
    }

    /// Copy a built-in starter into the project (optionally under a new name).
    pub fn workflow_copy(&self, name: String, save_as: Option<String>) {
        self.call("WorkflowCopyBuiltin", move |mut c| async move {
            let r = c
                .workflow_copy_builtin(pb::WorkflowCopyRequest {
                    name,
                    save_as: save_as.unwrap_or_default(),
                })
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Copied(Box::new(json_of(
                r, "copy",
            )?))))
        });
    }

    pub fn workflow_delete(&self, name: String) {
        self.call("WorkflowDelete", move |mut c| async move {
            c.workflow_delete(pb::WorkflowDeleteRequest { name: name.clone() })
                .await?;
            Ok(Reply::Workflow(WorkflowReply::Deleted(name)))
        });
    }

    /// Run a workflow (`spec` is a WorkflowRunSpec as JSON).
    pub fn workflow_run(&self, spec: serde_json::Value) {
        self.call("WorkflowRun", move |mut c| async move {
            let r = c
                .workflow_run(pb::WorkflowRunRequest {
                    spec_json: spec.to_string(),
                })
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Ran(Box::new(json_of(
                r, "run",
            )?))))
        });
    }

    /// Start, steer or read a workflow debug session (JSON as
    /// oxytalon_core::workflow_debug takes it).
    pub fn workflow_debug(&self, call: DebugCall, req: serde_json::Value) {
        self.call(call.op(), move |mut c| async move {
            let r = pb::WorkflowDebugRequest {
                json: req.to_string(),
            };
            let r = match call {
                DebugCall::Start => c.workflow_debug_start(r).await,
                DebugCall::Control => c.workflow_debug_control(r).await,
                DebugCall::State => c.workflow_debug_state(r).await,
            }?
            .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Debug(Box::new(json_of(
                r, "debug",
            )?))))
        });
    }

    pub fn workflow_hooks(&self) {
        self.call("WorkflowHooksGet", move |mut c| async move {
            let r = c
                .workflow_hooks_get(pb::WorkflowListRequest {})
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Hooks(json_list(json_of(
                r, "hooks",
            )?))))
        });
    }

    /// Whether workflow shell steps may run.
    pub fn workflow_shell(&self) {
        self.call("WorkflowShellGet", move |mut c| async move {
            let r = c
                .workflow_shell_get(pb::WorkflowListRequest {})
                .await?
                .into_inner();
            let v = json_of(r, "workflow shell")?;
            Ok(Reply::Workflow(WorkflowReply::Shell(
                v["enabled"].as_bool().unwrap_or(false),
            )))
        });
    }

    /// Switch workflow shell steps on or off (a person's call).
    pub fn workflow_shell_set(&self, enabled: bool) {
        self.call("WorkflowShellSet", move |mut c| async move {
            let r = c
                .workflow_shell_set(pb::WorkflowDebugRequest {
                    json: serde_json::json!({ "enabled": enabled }).to_string(),
                })
                .await?
                .into_inner();
            let v = json_of(r, "workflow shell")?;
            Ok(Reply::Workflow(WorkflowReply::Shell(
                v["enabled"].as_bool().unwrap_or(false),
            )))
        });
    }

    /// The background triggers and what they did.
    pub fn workflow_triggers(&self) {
        self.call("WorkflowTriggersGet", move |mut c| async move {
            let r = c
                .workflow_triggers_get(pb::WorkflowListRequest {})
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Triggers(Box::new(json_of(
                r,
                "workflow triggers",
            )?))))
        });
    }

    /// Replace the background triggers (a person's call). Setting them
    /// pins each workflow as it is saved now.
    pub fn workflow_triggers_set(&self, triggers: Vec<serde_json::Value>) {
        self.call("WorkflowTriggersSet", move |mut c| async move {
            let r = c
                .workflow_triggers_set(pb::WorkflowTriggersSetRequest {
                    triggers_json: serde_json::Value::Array(triggers).to_string(),
                })
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Triggers(Box::new(json_of(
                r,
                "workflow triggers",
            )?))))
        });
    }

    /// Replace the passive workflows (a person's call).
    pub fn workflow_hooks_set(&self, hooks: Vec<serde_json::Value>) {
        self.call("WorkflowHooksSet", move |mut c| async move {
            let r = c
                .workflow_hooks_set(pb::WorkflowHooksSetRequest {
                    hooks_json: serde_json::Value::Array(hooks).to_string(),
                })
                .await?
                .into_inner();
            Ok(Reply::Workflow(WorkflowReply::Hooks(json_list(json_of(
                r, "hooks",
            )?))))
        });
    }

    /// Inspect a JWT (`req` is an `InspectTokenReq` as JSON).
    pub fn auth_inspect_token(&self, req: serde_json::Value) {
        self.auth_json("AuthInspectToken", AuthKind::InspectToken, req);
    }

    /// Mint a manipulated JWT (`MintTokenReq` as JSON).
    pub fn auth_mint_token(&self, req: serde_json::Value) {
        self.auth_json("AuthMintToken", AuthKind::MintToken, req);
    }

    /// Analyse an OAuth/OIDC flow (`AnalyzeOAuthReq` as JSON).
    pub fn auth_analyze_oauth(&self, req: serde_json::Value) {
        self.auth_json("AuthAnalyzeOAuth", AuthKind::Oauth, req);
    }

    /// Compute and check a PKCE challenge (`CheckPkceReq` as JSON).
    pub fn auth_check_pkce(&self, req: serde_json::Value) {
        self.auth_json("AuthCheckPkce", AuthKind::Pkce, req);
    }

    /// Statically inspect a SAML message (`SamlMessageReq` as JSON).
    pub fn auth_inspect_saml(&self, req: serde_json::Value) {
        self.auth_json("AuthInspectSaml", AuthKind::SamlInspect, req);
    }

    /// Verify the signatures in a SAML message (`SamlMessageReq` as JSON).
    pub fn auth_verify_saml(&self, req: serde_json::Value) {
        self.auth_json("AuthVerifySaml", AuthKind::SamlVerify, req);
    }

    /// Build XML Signature Wrapping replay templates (`SamlMessageReq` as JSON).
    pub fn auth_saml_replay(&self, req: serde_json::Value) {
        self.auth_json("AuthSamlReplay", AuthKind::SamlReplay, req);
    }

    /// Preview the redirect-URI bypass candidates (`RedirectMutationsReq`).
    pub fn auth_redirect_mutations(&self, req: serde_json::Value) {
        self.auth_json("AuthRedirectMutations", AuthKind::Redirect, req);
    }

    /// One of the eight Auth workbench read/compute RPCs: forward the JSON
    /// request and tag the JSON reply with its tab.
    fn auth_json(&self, op: &'static str, kind: AuthKind, req: serde_json::Value) {
        self.call(op, move |mut c| async move {
            let r = pb::AuthJsonRequest {
                json: req.to_string(),
            };
            let reply = match kind {
                AuthKind::InspectToken => c.auth_inspect_token(r).await,
                AuthKind::MintToken => c.auth_mint_token(r).await,
                AuthKind::Oauth => c.auth_analyze_o_auth(r).await,
                AuthKind::Pkce => c.auth_check_pkce(r).await,
                AuthKind::SamlInspect => c.auth_inspect_saml(r).await,
                AuthKind::SamlVerify => c.auth_verify_saml(r).await,
                AuthKind::SamlReplay => c.auth_saml_replay(r).await,
                AuthKind::Redirect => c.auth_redirect_mutations(r).await,
            }?;
            Ok(Reply::Auth(
                kind,
                Box::new(json_of(reply.into_inner(), op)?),
            ))
        });
    }

    /// Start (or, with `dry_run`, preview) the active redirect-URI scan.
    pub fn oauth_redirect_scan(&self, req: pb::StartOAuthRedirectRequest) {
        self.call("StartOAuthRedirect", move |mut c| async move {
            let job = c.start_o_auth_redirect(req).await?.into_inner();
            Ok(Reply::AuthRedirectScan(Box::new(job)))
        });
    }

    /// One of the JS Miner reads (`req` is a `JsAssetsReq`, `JsAssetReq`,
    /// `JsItemsReq` or `JsAnalyzeReq` as JSON): forward the JSON request
    /// and tag the reply.
    /// A Components (vuln) call (module `vuln`): `req` is the JSON request.
    /// Every one goes through a `VulnJsonRequest` and returns JSON.
    pub fn vuln_json(&self, kind: VulnKind, req: serde_json::Value) {
        let op = match kind {
            VulnKind::Components | VulnKind::MoreComponents => "ListComponents",
            VulnKind::Component => "GetComponent",
            VulnKind::Lookup => "LookupVulnerabilities",
            VulnKind::ConfirmPreview | VulnKind::Confirm => "StartVulnConfirm",
        };
        self.call(op, move |mut c| async move {
            let r = pb::VulnJsonRequest {
                json: req.to_string(),
            };
            let reply = match kind {
                VulnKind::Components | VulnKind::MoreComponents => c.list_components(r).await,
                VulnKind::Component => c.get_component(r).await,
                VulnKind::Lookup => c.lookup_vulnerabilities(r).await,
                VulnKind::ConfirmPreview | VulnKind::Confirm => c.start_vuln_confirm(r).await,
            }?;
            Ok(Reply::Vuln(
                kind,
                Box::new(json_of(reply.into_inner(), op)?),
            ))
        });
    }

    pub fn js_json(&self, kind: JsKind, req: serde_json::Value) {
        let op = match kind {
            JsKind::Assets => "ListJsAssets",
            JsKind::Asset => "GetJsAsset",
            JsKind::Items | JsKind::MoreItems => "ListJsItems",
            JsKind::Analyze => "AnalyzeJs",
        };
        self.call(op, move |mut c| async move {
            let r = pb::JsJsonRequest {
                json: req.to_string(),
            };
            let reply = match kind {
                JsKind::Assets => c.list_js_assets(r).await,
                JsKind::Asset => c.get_js_asset(r).await,
                JsKind::Items | JsKind::MoreItems => c.list_js_items(r).await,
                JsKind::Analyze => c.analyze_js(r).await,
            }?;
            Ok(Reply::Js(kind, Box::new(json_of(reply.into_inner(), op)?)))
        });
    }

    /// A script taken apart (`UnpackJs`): its modules, or the code of one.
    /// Polled by the JS Miner view.
    pub fn unpack_js(&self, req: serde_json::Value) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = c
                .unpack_js(pb::JsJsonRequest {
                    json: req.to_string(),
                })
                .await?
                .into_inner();
            Ok(serde_json::from_str(&r.json).unwrap_or_default())
        })
    }

    /// The part of a stored script that bytes `offset..offset + length` of a
    /// flow's response make, laid out as in the whole script (`BeautifyJs`).
    /// Polled by the flow detail.
    pub fn beautify_js(
        &self,
        flow: i64,
        original: bool,
        offset: u64,
        length: u32,
    ) -> Receiver<Result<String, String>> {
        self.polled(move |mut c| async move {
            let req = serde_json::json!({
                "flow": flow, "original": original, "offset": offset, "length": length,
            });
            let r = c
                .beautify_js(pb::JsJsonRequest {
                    json: req.to_string(),
                })
                .await?
                .into_inner();
            let v: serde_json::Value = serde_json::from_str(&r.json)
                .map_err(|e| Status::internal(format!("beautify reply: {e}")))?;
            Ok(v["text"].as_str().unwrap_or_default().to_string())
        })
    }

    /// The live DOM's leads (`ListDomLeads`), or forget them all
    /// (`ClearDomLeads`). Polled by the Browser view.
    pub fn dom_leads(
        &self,
        clear: bool,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::DomJsonRequest {
                json: req.to_string(),
            };
            let reply = match clear {
                true => c.clear_dom_leads(r).await?,
                false => c.list_dom_leads(r).await?,
            };
            serde_json::from_str(&reply.into_inner().json)
                .map_err(|e| Status::internal(format!("live DOM reply: {e}")))
        })
    }

    /// What a page open in a linked browser holds (`GetPageState`): names
    /// and console messages, no values. Polled by the Browser view.
    pub fn page_state(
        &self,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::DomJsonRequest {
                json: req.to_string(),
            };
            let reply = c.get_page_state(r).await?.into_inner();
            serde_json::from_str(&reply.json)
                .map_err(|e| Status::internal(format!("page state reply: {e}")))
        })
    }

    /// Where pages of the linked browsers stop, and which stand still now
    /// (`ListPagePauses`). Polled by the Browser view.
    pub fn page_pauses(&self) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let reply = c.list_page_pauses(pb::DomJsonRequest::default()).await?;
            serde_json::from_str(&reply.into_inner().json)
                .map_err(|e| Status::internal(format!("pauses reply: {e}")))
        })
    }

    /// Stop pages somewhere, no longer, or let one go on (`SetPagePause`);
    /// answers like [`Self::page_pauses`].
    pub fn set_page_pause(
        &self,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::DomJsonRequest {
                json: req.to_string(),
            };
            let reply = c.set_page_pause(r).await?.into_inner();
            serde_json::from_str(&reply.json)
                .map_err(|e| Status::internal(format!("pauses reply: {e}")))
        })
    }

    /// What one call of a stopped page holds (`GetPausedValues`).
    pub fn paused_values(
        &self,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::DomJsonRequest {
                json: req.to_string(),
            };
            let reply = c.get_paused_values(r).await?.into_inner();
            // The reply is not named in an error: it holds the values.
            serde_json::from_str(&reply.json)
                .map_err(|_| Status::internal("the values could not be read"))
        })
    }

    /// One value of it, which somebody clicked to see (`GetPageValue`).
    pub fn page_value(
        &self,
        req: serde_json::Value,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let r = pb::DomJsonRequest {
                json: req.to_string(),
            };
            let reply = c.get_page_value(r).await?.into_inner();
            // The reply is not named in an error: it holds the value.
            serde_json::from_str(&reply.json)
                .map_err(|_| Status::internal("the value could not be read"))
        })
    }

    /// The code of call `frame` in the stack that sent a flow or made a
    /// lead (`GetRequestCode`). Polled by the view that shows it.
    pub fn request_code(
        &self,
        of: CodeOf,
        frame: usize,
        as_served: bool,
    ) -> Receiver<Result<serde_json::Value, String>> {
        self.polled(move |mut c| async move {
            let (what, id) = match of {
                CodeOf::Flow(id) => ("flow", id),
                CodeOf::Lead(id) => ("lead", id),
            };
            let req = serde_json::json!({
                what: id, "frame": frame, "lines": 200, "as_served": as_served,
            });
            let r = c
                .get_request_code(pb::JsJsonRequest {
                    json: req.to_string(),
                })
                .await?
                .into_inner();
            serde_json::from_str(&r.json)
                .map_err(|e| Status::internal(format!("request code reply: {e}")))
        })
    }

    /// A DOM-scan read (module `dom`): `req` is the JSON request.
    pub fn dom_json(&self, kind: DomKind, req: serde_json::Value) {
        let op = match kind {
            DomKind::Shapes => "DomShapes",
            DomKind::Snapshots => "DomSnapshots",
            DomKind::Snapshot => "DomSnapshot",
        };
        self.call(op, move |mut c| async move {
            let r = pb::DomJsonRequest {
                json: req.to_string(),
            };
            let reply = match kind {
                DomKind::Shapes => c.dom_shapes(r).await,
                DomKind::Snapshots => c.dom_snapshots(r).await,
                DomKind::Snapshot => c.dom_snapshot(r).await,
            }?;
            Ok(Reply::Dom(kind, Box::new(json_of(reply.into_inner(), op)?)))
        });
    }

    /// An API workbench call (module `api`): `req` is the JSON request.
    pub fn api_json(&self, kind: ApiKind, req: serde_json::Value) {
        let op = api_op(kind);
        self.call(op, move |mut c| async move {
            let r = pb::ApiJsonRequest {
                json: req.to_string(),
            };
            let reply = match kind {
                ApiKind::List => c.list_apis(r).await,
                ApiKind::Get => c.get_api(r).await,
                ApiKind::Coverage | ApiKind::GraphqlCoverage => c.api_coverage(r).await,
                ApiKind::Unmatched => c.api_unmatched(r).await,
                ApiKind::Rematch => c.api_rematch(r).await,
                ApiKind::Flow => c.api_flow(r).await,
                ApiKind::Delete => c.delete_api(r).await,
                ApiKind::AuthzPolicy => c.get_api_authz_policy(r).await,
                ApiKind::AuthzPolicySet => c.set_api_authz_policy(r).await,
                ApiKind::AuthzStart => c.start_api_authz(r).await,
                ApiKind::AuthzMatrix => c.api_authz_matrix(r).await,
            }?;
            Ok(Reply::Api(kind, Box::new(json_of(reply.into_inner(), op)?)))
        });
    }

    /// Start (or, with `"dry_run": true`, preview) the `graphql_scan` job;
    /// `req` is the JSON request.
    pub fn graphql_scan(&self, req: serde_json::Value) {
        self.call("StartGraphqlScan", move |mut c| async move {
            let job = c
                .start_graphql_scan(pb::ApiJsonRequest {
                    json: req.to_string(),
                })
                .await?
                .into_inner();
            Ok(Reply::GraphqlScan(Box::new(job)))
        });
    }

    /// Start (or, with `"dry_run": true`, preview) the `api_undocumented`
    /// job; `req` is the JSON request.
    pub fn api_undocumented(&self, req: serde_json::Value) {
        self.call("StartApiUndocumented", move |mut c| async move {
            let job = c
                .start_api_undocumented(pb::ApiJsonRequest {
                    json: req.to_string(),
                })
                .await?
                .into_inner();
            Ok(Reply::ApiUndocumented(Box::new(job)))
        });
    }

    /// Start (or, with `dry_run`, preview) the source-map fetch job.
    pub fn js_map_fetch(&self, req: pb::StartJsMapFetchRequest) {
        self.call("StartJsMapFetch", move |mut c| async move {
            let job = c.start_js_map_fetch(req).await?.into_inner();
            Ok(Reply::JsMapFetch(Box::new(job)))
        });
    }

    /// Start (or, with `dry_run`, preview) the script-chunk fetch job.
    pub fn js_chunk_fetch(&self, req: pb::StartJsChunkFetchRequest) {
        self.call("StartJsChunkFetch", move |mut c| async move {
            let job = c.start_js_chunk_fetch(req).await?.into_inner();
            Ok(Reply::JsChunkFetch(Box::new(job)))
        });
    }

    /// A page of the Logger timeline for `filter` (a TimelineFilter as
    /// JSON); `seq` comes back with the reply so stale pages can be dropped.
    pub fn logger_timeline(&self, seq: u64, filter: serde_json::Value) {
        self.call("LoggerTimeline", move |mut c| async move {
            let r = c
                .logger_timeline(pb::LoggerTimelineRequest {
                    filter_json: filter.to_string(),
                })
                .await?
                .into_inner();
            let v = serde_json::from_str(&r.json)
                .map_err(|e| ApiError::local(format!("timeline: {e}")))?;
            Ok(Reply::LogPage(seq, Box::new(v)))
        });
    }

    /// The trace of a flow or (with `finding`) a finding.
    pub fn logger_trace(&self, seq: u64, flow_id: i64, finding_id: i64) {
        self.call("LoggerTrace", move |mut c| async move {
            let r = c
                .logger_trace(pb::LoggerTraceRequest {
                    flow_id,
                    finding_id,
                })
                .await?
                .into_inner();
            let v = serde_json::from_str(&r.json)
                .map_err(|e| ApiError::local(format!("trace: {e}")))?;
            Ok(Reply::LogTrace(seq, Box::new(v)))
        });
    }

    pub fn compare_flows(&self, req: pb::CompareFlowsRequest) {
        self.call("CompareFlows", move |mut c| async move {
            let r = c.compare_flows(req).await?.into_inner();
            Ok(Reply::Compared(Box::new(compare_report(&r)?)))
        });
    }

    pub fn compare_identities(&self, req: pb::CompareIdentitiesRequest) {
        self.call("CompareIdentities", move |mut c| async move {
            let r = c.compare_identities(req).await?.into_inner();
            Ok(Reply::Compared(Box::new(compare_report(&r)?)))
        });
    }

    /// A flow's request line and status, for the Comparer.
    pub fn compare_flow_label(&self, id: i64) {
        self.call("CompareFlowLabel", move |mut c| async move {
            let f = c
                .get_flow(pb::GetFlowRequest {
                    id,
                    max_bytes: 0,
                    offset: 0,
                    decoded: false,
                    hide_credentials: false,
                })
                .await?
                .into_inner()
                .flow
                .ok_or_else(|| ApiError::local("GetFlow returned no flow"))?;
            Ok(Reply::CompareFlowLabel(
                id,
                format!(
                    "{} {}://{}:{}{} → {}",
                    f.method,
                    f.scheme,
                    f.host,
                    f.port,
                    f.path,
                    f.status.map_or("no response".into(), |s| s.to_string())
                ),
            ))
        });
    }

    pub fn list_job_results(&self, at: ResultsRequest, req: pb::ListJobResultsRequest) {
        self.call("ListJobResults", move |mut c| async move {
            let r = c.list_job_results(req).await?.into_inner();
            Ok(Reply::JobResults(at, r))
        });
    }

    /// Decode the bodies of flows recorded before decoded search, batch by
    /// batch until none is left (`ReindexFlows`).
    pub fn reindex_flows(&self) {
        self.call("ReindexFlows", |mut c| async move {
            let (mut processed, mut reindexed) = (0, 0);
            loop {
                let r = c
                    .reindex_flows(pb::ReindexFlowsRequest { max_flows: 0 })
                    .await?
                    .into_inner();
                processed += r.processed;
                reindexed += r.reindexed;
                if r.remaining == 0 || r.processed == 0 {
                    return Ok(Reply::Info(format!(
                        "reindex: {processed} flows decoded, {reindexed} full-text entries updated, {} remaining",
                        r.remaining
                    )));
                }
            }
        });
    }

    pub fn diff(&self, a: i64, b: i64, request: bool) {
        self.diff_with(a, b, request, false);
    }

    /// Diff two flows; with `raw`, bodies byte for byte as captured instead
    /// of decoded.
    pub fn diff_with(&self, a: i64, b: i64, request: bool, raw: bool) {
        self.call("DiffFlows", move |mut c| async move {
            let r = c
                .diff_flows(pb::DiffFlowsRequest { a, b, request, raw })
                .await?;
            Ok(Reply::Diff(r.into_inner()))
        });
    }
}

impl Backend {
    pub fn list_approvals(&self) {
        self.call("ListApprovals", |mut c| async move {
            let r = c
                .list_approvals(pb::ListApprovalsRequest {
                    pending_only: false,
                })
                .await?;
            Ok(Reply::Approvals(r.into_inner().approvals))
        });
    }

    pub fn get_approval(&self, id: u64) {
        self.call("GetApproval", move |mut c| async move {
            let r = c.get_approval(pb::GetApprovalRequest { id }).await?;
            Ok(Reply::Approval(Box::new(r.into_inner())))
        });
    }

    /// Approve: the daemon runs the action and answers when it has run.
    pub fn approve(&self, id: u64) {
        self.call("Approve", move |mut c| async move {
            let r = c.approve(pb::ApproveRequest { id }).await?;
            Ok(Reply::Decided(Box::new(r.into_inner())))
        });
    }

    pub fn reject(&self, id: u64, reason: String) {
        self.call("Reject", move |mut c| async move {
            let r = c.reject(pb::RejectRequest { id, reason }).await?;
            Ok(Reply::Decided(Box::new(r.into_inner())))
        });
    }

    pub fn get_agent_policy(&self) {
        self.call("GetAgentPolicy", |mut c| async move {
            let r = c.get_agent_policy(pb::GetAgentPolicyRequest {}).await?;
            Ok(Reply::AgentPolicy(r.into_inner()))
        });
    }

    pub fn set_agent_policy(&self, mode: Option<String>, max_requests_per_hour: Option<u32>) {
        self.call("SetAgentPolicy", move |mut c| async move {
            let r = c
                .set_agent_policy(pb::SetAgentPolicyRequest {
                    mode,
                    max_requests_per_hour,
                    import_dir: None,
                })
                .await?;
            Ok(Reply::AgentPolicy(r.into_inner()))
        });
    }

    /// Set the folder agents may import from without asking; empty closes it.
    pub fn set_agent_import_dir(&self, dir: String) {
        self.call("SetAgentPolicy", move |mut c| async move {
            let r = c
                .set_agent_policy(pb::SetAgentPolicyRequest {
                    mode: None,
                    max_requests_per_hour: None,
                    import_dir: Some(dir),
                })
                .await?;
            Ok(Reply::AgentPolicy(r.into_inner()))
        });
    }

    /// The passphrase lock as it is now.
    pub fn lock_status(&self) {
        self.call("LockStatus", |mut c| async move {
            let r = c.lock_status(pb::LockStatusRequest { require: false });
            Ok(Reply::Lock(r.await?.into_inner()))
        });
    }

    /// Ask for the passphrase now, when it is needed at all.
    pub fn unlock(&self) {
        self.call("Unlock", |mut c| async move {
            let r = c.lock_status(pb::LockStatusRequest { require: true });
            Ok(Reply::Lock(r.await?.into_inner()))
        });
    }

    /// Forget the token, here and in the daemon.
    pub fn lock_now(&self) {
        let keys = self.keys();
        self.call("LockAgain", move |mut c| async move {
            let r = c.lock_again(pb::LockAgainRequest {}).await;
            // Also when the daemon did not answer.
            keys.set_token(None);
            r?;
            let r = c.lock_status(pb::LockStatusRequest { require: false });
            Ok(Reply::Lock(r.await?.into_inner()))
        });
    }

    /// Set a passphrase, or another one than `current`. The caller polls.
    pub fn set_lock(
        &self,
        current: Option<String>,
        passphrase: String,
    ) -> Receiver<Result<(), String>> {
        let keys = self.keys();
        self.polled(move |mut c| async move {
            let r = c.set_lock(pb::SetLockRequest {
                current,
                passphrase,
            });
            keys.set_token(Some(&r.await?.into_inner().token));
            Ok(())
        })
    }

    pub fn remove_lock(&self, current: String) -> Receiver<Result<(), String>> {
        let keys = self.keys();
        self.polled(move |mut c| async move {
            c.remove_lock(pb::RemoveLockRequest { current }).await?;
            keys.set_token(None);
            Ok(())
        })
    }

    /// Stop showing that the lock went missing.
    pub fn dismiss_lock(&self) {
        self.call("DismissLockNotice", |mut c| async move {
            c.dismiss_lock_notice(pb::DismissLockNoticeRequest {})
                .await?;
            let r = c.lock_status(pb::LockStatusRequest { require: false });
            Ok(Reply::Lock(r.await?.into_inner()))
        });
    }

    /// The kill switch.
    pub fn stop_agents(&self, reason: String) {
        self.call("StopAgents", move |mut c| async move {
            let r = c.stop_agents(pb::StopAgentsRequest { reason }).await?;
            Ok(Reply::AgentPolicy(r.into_inner()))
        });
    }

    pub fn resume_agents(&self) {
        self.call("ResumeAgents", |mut c| async move {
            let r = c.resume_agents(pb::ResumeAgentsRequest {}).await?;
            Ok(Reply::AgentPolicy(r.into_inner()))
        });
    }

    pub fn list_ws_connections(&self) {
        self.call("ListWsConnections", |mut c| async move {
            let r = c
                .list_ws_connections(pb::ListWsConnectionsRequest {
                    limit: 500,
                    offset: 0,
                })
                .await?;
            Ok(Reply::WsConnections(r.into_inner().connections))
        });
    }

    /// Messages of a connection after `after_seq` (all when `None`).
    pub fn list_ws_messages(&self, flow_id: i64, after_seq: Option<i64>) {
        self.call("ListWsMessages", move |mut c| async move {
            let r = c
                .list_ws_messages(pb::ListWsMessagesRequest {
                    flow_id,
                    after_seq,
                    limit: 5000,
                    ..Default::default()
                })
                .await?;
            Ok(Reply::WsMessages(flow_id, r.into_inner().messages))
        });
    }

    /// Open a new WebSocket connection and send messages on it.
    pub fn replay_web_socket(&self, req: pb::ReplayWebSocketRequest) {
        self.call("ReplayWebSocket", move |mut c| async move {
            let r = c.replay_web_socket(req).await?;
            Ok(Reply::WsReplayed(r.into_inner()))
        });
    }

    /// Read a file here (the daemon may be remote) and import it.
    pub fn import_api(
        &self,
        path: std::path::PathBuf,
        name: String,
        base_url: Option<String>,
        include_unsafe: bool,
        dry_run: bool,
        env_path: Option<std::path::PathBuf>,
    ) {
        self.call("ImportApi", move |mut c| async move {
            let invalid = |message: String| ApiError {
                code: "invalid_argument".into(),
                message,
            };
            let meta = tokio::fs::metadata(&path)
                .await
                .map_err(|e| invalid(format!("{}: {e}", path.display())))?;
            if meta.len() > IMPORT_MAX {
                return Err(invalid(format!(
                    "{} is larger than {} MiB",
                    path.display(),
                    IMPORT_MAX >> 20
                )));
            }
            let data = tokio::fs::read(&path)
                .await
                .map_err(|e| invalid(format!("{}: {e}", path.display())))?;
            let env = match env_path {
                Some(p) => tokio::fs::read(&p)
                    .await
                    .map_err(|e| invalid(format!("{}: {e}", p.display())))?,
                None => Vec::new(),
            };
            let r = c
                .import_api(pb::ImportApiRequest {
                    data,
                    name,
                    base_url,
                    include_unsafe,
                    dry_run,
                    env,
                    files: Vec::new(),
                })
                .await?;
            Ok(Reply::Imported(Box::new(r.into_inner())))
        });
    }

    pub fn list_imports(&self) {
        self.call("ListImports", |mut c| async move {
            let r = c.list_imports(pb::ListImportsRequest {}).await?;
            Ok(Reply::Imports(r.into_inner().imports))
        });
    }

    pub fn get_import(&self, id: i64) {
        self.call("GetImport", move |mut c| async move {
            let r = c.get_import(pb::GetImportRequest { id }).await?;
            Ok(Reply::Import(Box::new(r.into_inner())))
        });
    }

    pub fn list_sessions(&self) {
        self.call("ListSessionProfiles", |mut c| async move {
            let r = c
                .list_session_profiles(pb::ListSessionProfilesRequest {})
                .await?;
            Ok(Reply::Sessions(r.into_inner().profiles))
        });
    }

    pub fn create_session(&self, name: String) {
        self.call("CreateSessionProfile", move |mut c| async move {
            let r = c
                .create_session_profile(pb::CreateSessionProfileRequest { name })
                .await?;
            Ok(Reply::SessionSaved(Box::new(r.into_inner())))
        });
    }

    pub fn delete_session(&self, profile: String) {
        self.call("DeleteSessionProfile", move |mut c| async move {
            let r = c
                .delete_session_profile(pb::DeleteSessionProfileRequest { profile })
                .await?;
            Ok(Reply::SessionDeleted(r.into_inner().name))
        });
    }

    pub fn update_session(
        &self,
        profile: String,
        change: pb::update_session_profile_request::Change,
    ) {
        self.call("UpdateSessionProfile", move |mut c| async move {
            let r = c
                .update_session_profile(pb::UpdateSessionProfileRequest {
                    profile,
                    change: Some(change),
                })
                .await?;
            Ok(Reply::SessionSaved(Box::new(r.into_inner())))
        });
    }

    /// Fetch an OAuth 2 token for the profile now (people only): the reply
    /// is the profile with its token details, or the token endpoint's error.
    pub fn fetch_session_token(&self, profile: String) {
        self.call("FetchSessionToken", move |mut c| async move {
            let r = c
                .fetch_session_token(pb::GetSessionProfileRequest { profile })
                .await?;
            Ok(Reply::SessionSaved(Box::new(r.into_inner())))
        });
    }

    pub fn run_session_macro(&self, profile: String, name: String) {
        self.call("RunSessionMacro", move |mut c| async move {
            let r = c
                .run_session_macro(pb::RunSessionMacroRequest {
                    profile,
                    r#macro: name,
                })
                .await?;
            Ok(Reply::MacroRun(Box::new(r.into_inner())))
        });
    }

    /// Run a profile's session check (with `relogin`, its login macro
    /// when it says logged out, then the check again).
    pub fn run_session_check(&self, profile: String, relogin: bool) {
        self.call("RunSessionCheck", move |mut c| async move {
            let r = c
                .run_session_check(pb::RunSessionCheckRequest { profile, relogin })
                .await?;
            Ok(Reply::CheckRun(Box::new(r.into_inner())))
        });
    }

    /// Resolve `host` and report the scope decision. Failures (a name that
    /// does not resolve) come back in the reply, for the view that asked.
    pub fn check_scope(&self, purpose: CheckFor, host: String, port: u16, path: Option<String>) {
        self.call("CheckScope", move |mut c| async move {
            let result = c
                .check_scope(pb::CheckScopeRequest {
                    host: host.clone(),
                    port: port.into(),
                    path: path.clone(),
                })
                .await
                .map(|r| r.into_inner())
                .map_err(ApiError::from);
            Ok(Reply::ScopeChecked(Box::new(ScopeCheck {
                purpose,
                host,
                port,
                path,
                result,
            })))
        });
    }

    /// Replace the working scope (`None` clears it). It narrows the
    /// engagement scope and can never widen it; the daemon audits it.
    pub fn set_working_scope(&self, scope: Option<pb::Scope>) {
        self.call("SetWorkingScope", move |mut c| async move {
            c.set_working_scope(pb::SetWorkingScopeRequest {
                scope: scope.clone(),
            })
            .await?;
            Ok(Reply::WorkingScopeSet(scope))
        });
    }

    /// Open a new engagement with this scope (the only way to widen it;
    /// write-once and audited by the daemon).
    pub fn new_engagement(&self, name: String, scope: pb::Scope) {
        self.call("NewEngagement", move |mut c| async move {
            let r = c
                .new_engagement(pb::NewEngagementRequest {
                    name,
                    scope: Some(scope),
                })
                .await?
                .into_inner();
            Ok(Reply::EngagementOpened(r.engagement.unwrap_or_default()))
        });
    }

    /// One level of the site map (`depth` levels below `key`).
    pub fn site_map(&self, key: SiteMapKey, filter: String, depth: u32, limit: u32) {
        self.call("SiteMap", move |mut c| async move {
            let r = c
                .site_map(pb::SiteMapRequest {
                    filter,
                    host: key.host.clone().unwrap_or_default(),
                    under: key.under.clone(),
                    depth,
                    limit,
                    after: key.after.clone(),
                    max_flows: 0,
                })
                .await
                .map(|r| r.into_inner())
                .map_err(ApiError::from);
            Ok(Reply::SiteMap(key, Box::new(r)))
        });
    }

    /// Scan-to-scan diff: two finished job ids.
    pub fn findings_diff(&self, was: i64, now: i64) {
        self.call("FindingsDiff", move |mut c| async move {
            let r = c
                .findings_diff(pb::FindingsDiffRequest {
                    was_job_id: was,
                    now_job_id: now,
                    filter: None,
                })
                .await?;
            Ok(Reply::FindingsDiff(Box::new(r.into_inner())))
        });
    }

    pub fn list_findings(&self, filter: pb::FindingFilter) {
        self.call("ListFindings", move |mut c| async move {
            let r = c
                .list_findings(pb::ListFindingsRequest {
                    filter: Some(filter),
                    limit: 0,
                    offset: 0,
                })
                .await?;
            Ok(Reply::Findings(r.into_inner()))
        });
    }

    /// Every finding (default filter), for the Dashboard summary card. The
    /// reply routes to the Dashboard, not the Findings view.
    /// Load the payload library: the built-in groups and the groups loaded
    /// extensions provide, each with its payloads (capped), for the "Insert
    /// payload" menu and the Intruder's named payload sets.
    pub fn payload_library(&self) {
        use crate::editor::{PayloadGroup, PayloadLibrary};
        self.call("ListPayloadGroups", move |mut c| async move {
            let list = c
                .list_payload_groups(pb::ListPayloadGroupsRequest {})
                .await?
                .into_inner();
            let v: serde_json::Value = serde_json::from_str(&list.json).unwrap_or_default();
            let mut groups = Vec::new();
            if let Some(arr) = v["groups"].as_array() {
                for g in arr {
                    let Some(id) = g["id"].as_str() else { continue };
                    let title = g["title"].as_str().unwrap_or(id).to_string();
                    let one = c
                        .get_payload_group(pb::GetPayloadGroupRequest {
                            id: id.to_string(),
                            limit: 500,
                        })
                        .await?
                        .into_inner();
                    let pv: serde_json::Value = serde_json::from_str(&one.json).unwrap_or_default();
                    let items = pv["payloads"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|p| match p.as_str() {
                                    Some(s) => s.as_bytes().to_vec(),
                                    None => p["hex"].as_str().map(decode_hex).unwrap_or_default(),
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    groups.push(PayloadGroup {
                        id: id.to_string(),
                        title,
                        items,
                    });
                }
            }
            Ok(Reply::PayloadLibrary(Box::new(PayloadLibrary { groups })))
        });
    }

    pub fn dashboard_findings(&self) {
        self.call("ListFindings", move |mut c| async move {
            let r = c
                .list_findings(pb::ListFindingsRequest {
                    filter: Some(pb::FindingFilter::default()),
                    limit: 0,
                    offset: 0,
                })
                .await?;
            Ok(Reply::DashFindings(Box::new(r.into_inner())))
        });
    }

    pub fn get_finding(&self, id: i64) {
        self.call("GetFinding", move |mut c| async move {
            let r = c.get_finding(pb::GetFindingRequest { id }).await?;
            Ok(Reply::Finding(Box::new(r.into_inner())))
        });
    }

    pub fn set_finding_status(&self, id: i64, status: &'static str, note: Option<String>) {
        self.call("SetFindingStatus", move |mut c| async move {
            let r = c
                .set_finding_status(pb::SetFindingStatusRequest {
                    id,
                    status: status.into(),
                    note,
                })
                .await?;
            Ok(Reply::FindingUpdated(Box::new(r.into_inner())))
        });
    }

    pub fn passive_status(&self) {
        self.call("PassiveScanStatus", |mut c| async move {
            let r = c
                .passive_scan_status(pb::PassiveScanStatusRequest {})
                .await?;
            Ok(Reply::PassiveStatus(r.into_inner()))
        });
    }

    /// Rescan stored flows to the end, batch by batch, then report.
    pub fn rescan_passive(&self, restart: bool) {
        self.call("RescanPassive", move |mut c| async move {
            let (mut processed, mut new_findings, mut first) = (0, 0, true);
            loop {
                let p = c
                    .rescan_passive(pb::RescanPassiveRequest {
                        batch: 0,
                        restart: restart && first,
                    })
                    .await?
                    .into_inner();
                first = false;
                processed += p.processed;
                new_findings += p.new_findings;
                if p.remaining == 0 || p.processed == 0 {
                    break;
                }
            }
            Ok(Reply::Info(format!(
                "rescan done: {processed} flows, {new_findings} new findings"
            )))
        });
    }

    /// The agents' recent flows and calls and the audit tail, for the live
    /// feed.
    pub fn agent_feed(&self) {
        self.call("AgentFeed", |mut c| async move {
            let flows = c
                .query_flows(pb::QueryFlowsRequest {
                    query: crate::state::AGENT_FLOWS_QUERY.into(),
                    limit: 100,
                    ..Default::default()
                })
                .await?
                .into_inner()
                .flows;
            let audit = c
                .audit(pb::AuditRequest {
                    limit: 300,
                    verify: false,
                })
                .await?
                .into_inner()
                .entries;
            // A daemon from before this kind refuses the filter.
            let calls = c
                .logger_timeline(pb::LoggerTimelineRequest {
                    filter_json: serde_json::json!({ "kinds": ["call"], "limit": 200 }).to_string(),
                })
                .await
                .ok()
                .and_then(|r| serde_json::from_str::<serde_json::Value>(&r.into_inner().json).ok())
                .and_then(|mut v| match v["entries"].take() {
                    serde_json::Value::Array(a) => Some(a),
                    _ => None,
                })
                .unwrap_or_default();
            Ok(Reply::AgentFeed(flows, audit, calls))
        });
    }
}

async fn update_request(
    c: &mut Client,
    id: i64,
    request: Vec<u8>,
) -> Result<pb::ReplaySession, ApiError> {
    let r = c
        .update_replay_session(pb::UpdateReplaySessionRequest {
            session: id.to_string(),
            request: Some(request),
            ..Default::default()
        })
        .await?;
    r.into_inner()
        .session
        .ok_or_else(|| ApiError::local("no session in reply"))
}

/// Run `oxytalon status` (which starts the daemon), then connect, retrying
/// while the daemon opens its socket. For a remote endpoint `status` runs on
/// the remote host over ssh; the app never runs an engine itself.
async fn start_daemon(endpoint: &Endpoint, keys: &Keys) -> Result<Client, ApiError> {
    let project = match endpoint {
        Endpoint::Local(p) => p,
        Endpoint::Remote(r) => {
            r.start_daemon().await?;
            let mut last = ApiError::local("no connection");
            for _ in 0..5 {
                match endpoint.connect(keys.clone()).await {
                    Ok(c) => return Ok(c),
                    Err(e) => last = e,
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            return Err(last);
        }
    };
    let p = project.to_path_buf();
    tokio::task::spawn_blocking(move || crate::daemon::run_cli(&p, &["status"]))
        .await
        .map_err(|e| ApiError::local(e.to_string()))??;
    let mut last = String::new();
    for _ in 0..50 {
        match endpoint.connect(keys.clone()).await {
            Ok(c) => return Ok(c),
            Err(e) => last = e.message,
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(ApiError::local(format!(
        "started a daemon but could not connect: {last}"
    )))
}

/// Wait until the daemon has the key of its project, if it lacks it: until
/// then it answers little more than its status. False when it went away.
async fn unlocked(
    client: &mut Client,
    waiting: &Mutex<Option<Client>>,
    send: &impl Fn(Msg),
    live: &impl Fn() -> bool,
) -> bool {
    let mut told = None;
    while live() {
        let keys = match client.status(pb::StatusRequest {}).await {
            Ok(s) => s.into_inner().keys.unwrap_or_default(),
            // What is wrong is told by the call that follows.
            Err(_) => return told.is_none(),
        };
        if !keys.encrypted || keys.state != "locked" {
            return true;
        }
        if told.as_ref() != Some(&keys) {
            if let Ok(mut w) = waiting.lock() {
                *w = Some(client.clone());
            }
            send(Msg::Conn(ConnState::Locked(Box::new(keys.clone()))));
            told = Some(keys);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    false
}

/// Subscribe, publish the client, forward events until the stream ends.
async fn pump(
    mut client: Client,
    slot: &Mutex<Option<Client>>,
    waiting: &Mutex<Option<Client>>,
    send: &impl Fn(Msg),
    live: &impl Fn() -> bool,
) {
    let open = unlocked(&mut client, waiting, send, live).await;
    if live()
        && let Ok(mut w) = waiting.lock()
    {
        *w = None;
    }
    if !open {
        return;
    }
    let mut stream = match client
        .subscribe(pb::SubscribeRequest { flow_query: None })
        .await
    {
        Ok(s) => s.into_inner(),
        Err(e) => {
            send(Msg::Error {
                op: "Subscribe",
                err: e.into(),
            });
            return;
        }
    };
    // Subscribed before announcing the connection, so the snapshots the UI
    // loads next cannot miss an event.
    if let Ok(mut s) = slot.lock() {
        *s = Some(client);
    }
    send(Msg::Conn(ConnState::Connected));
    while live() {
        match tokio::time::timeout(Duration::from_millis(500), stream.message()).await {
            Err(_) => continue,
            Ok(Ok(Some(ev))) => send(Msg::Event(ev)),
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                send(Msg::Error {
                    op: "Subscribe",
                    err: e.into(),
                });
                break;
            }
        }
    }
    if live()
        && let Ok(mut s) = slot.lock()
    {
        *s = None;
    }
}

/// A flow's target and exact request, as replay takes them: HTTP/2
/// streams translated to an HTTP/1.1 target hold HTTP/1.1 bytes.
pub fn fuzz_base_of_flow(f: &pb::Flow) -> Result<FuzzBase, ApiError> {
    if f.host.is_empty() || f.port == 0 {
        return Err(ApiError::local(format!("flow {} has no target", f.id)));
    }
    let req = f
        .request
        .as_ref()
        .ok_or_else(|| ApiError::local(format!("flow {} has no request", f.id)))?;
    let mut request = Vec::new();
    for part in [&req.head, &req.body].into_iter().flatten() {
        if part.truncated || req.body_capture_truncated {
            return Err(ApiError::local(format!(
                "flow {}'s request is too large to edit here; use `oxytalon fuzz start --from-flow {}`",
                f.id, f.id
            )));
        }
        request.extend_from_slice(&part.data);
    }
    let http_version = if f.http_version == "HTTP/2" && !request.starts_with(b":") {
        "HTTP/1.1".to_string()
    } else {
        f.http_version.clone()
    };
    let sni = f
        .tls
        .as_ref()
        .and_then(|t| t.sni.clone())
        .filter(|s| !s.eq_ignore_ascii_case(&f.host));
    Ok(FuzzBase {
        label: format!("flow #{}", f.id),
        url: format!("{}://{}:{}", f.scheme, f.host, f.port),
        sni,
        http_version,
        request,
    })
}

/// The WebSocket connection `id`'s last client message, as the Fuzzer's
/// base for a WebSocket fuzz: its payload goes in the editor, marked.
pub fn fuzz_ws_base_of_flow(
    id: i64,
    f: &pb::Flow,
    messages: &[pb::WsMessage],
) -> Result<FuzzBase, ApiError> {
    if f.host.is_empty() || f.port == 0 {
        return Err(ApiError::local(format!("flow {id} has no target")));
    }
    let scheme = if f.scheme == "https" { "wss" } else { "ws" };
    let last = messages
        .iter()
        .rfind(|m| m.direction == "to_server" && (m.opcode == "text" || m.opcode == "binary"))
        .ok_or_else(|| {
            ApiError::local(format!("connection #{id} has no client messages to fuzz"))
        })?;
    let sni = f
        .tls
        .as_ref()
        .and_then(|t| t.sni.clone())
        .filter(|s| !s.eq_ignore_ascii_case(&f.host));
    Ok(FuzzBase {
        label: format!("connection #{id}'s last client message"),
        url: format!("{scheme}://{}:{}", f.host, f.port),
        sni,
        http_version: f.http_version.clone(),
        request: last.payload.clone(),
    })
}

/// An extension bundle's files, held from its review to its install.
#[derive(Debug, Clone, Default)]
pub struct ExtensionBundle {
    pub manifest: String,
    pub component: Vec<u8>,
    /// The text of `oxytalon-extension.sig`; empty when unsigned.
    pub signature: String,
}

impl ExtensionBundle {
    fn request(&self) -> pb::InstallExtensionRequest {
        pb::InstallExtensionRequest {
            manifest: self.manifest.clone(),
            component: self.component.clone(),
            signature: self.signature.clone(),
            ..Default::default()
        }
    }
}

/// Where a bundle to review comes from.
#[derive(Debug, Clone)]
pub enum BundleSource {
    Directory(PathBuf),
    Read(ExtensionBundle),
}

/// A question about, or a change to, the trusted publishers.
#[derive(Debug, Clone)]
pub enum PublisherCall {
    List,
    Trust {
        name: String,
        key: String,
    },
    /// By name or key.
    Remove(String),
}

/// The files of a bundle directory. Only the manifest's `component` key is
/// read here; the daemon checks the rest.
pub fn read_bundle(dir: &std::path::Path) -> Result<ExtensionBundle, ApiError> {
    let local = |code: &str, message: String| ApiError {
        code: code.into(),
        message,
    };
    let mpath = dir.join("oxytalon-extension.toml");
    let manifest = std::fs::read_to_string(&mpath)
        .map_err(|e| local("not_found", format!("cannot read {}: {e}", mpath.display())))?;
    let table: toml::Table = toml::from_str(&manifest)
        .map_err(|e| local("invalid_argument", format!("{}: {e}", mpath.display())))?;
    let Some(component) = table.get("component").and_then(|v| v.as_str()) else {
        return Err(local(
            "invalid_argument",
            "the manifest names no component file".into(),
        ));
    };
    let rel = std::path::Path::new(component);
    if rel
        .components()
        .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return Err(local(
            "invalid_argument",
            format!("component {component:?}: give a file inside the bundle directory"),
        ));
    }
    let cpath = dir.join(rel);
    let bytes = std::fs::read(&cpath)
        .map_err(|e| local("not_found", format!("cannot read {}: {e}", cpath.display())))?;
    let spath = dir.join("oxytalon-extension.sig");
    let signature = match std::fs::read_to_string(&spath) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        // Never treat as unsigned what came with a signature.
        Err(e) => {
            return Err(local(
                "not_found",
                format!("cannot read {}: {e}", spath.display()),
            ));
        }
    };
    Ok(ExtensionBundle {
        manifest,
        component: bytes,
        signature,
    })
}

/// How far a [`Backend::backup`] is, in bytes, and whether to stop it.
#[derive(Default)]
pub struct BackupRun {
    pub done: AtomicU64,
    /// An estimate.
    pub total: AtomicU64,
    pub stop: AtomicBool,
}

/// A file being written, which is removed unless it was finished (`file`
/// taken), also when the app closes meanwhile.
struct Unfinished<'a> {
    file: Option<std::fs::File>,
    at: &'a Path,
}

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if let Some(f) = self.file.take() {
            drop(f);
            let _ = std::fs::remove_file(self.at);
        }
    }
}

/// Make a new file only the owner can read (refuses to overwrite one).
fn new_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Write such a file.
fn write_new_private(path: &Path, data: &[u8]) -> Result<(), ApiError> {
    new_private(path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, data))
        .map_err(|e| ApiError::local(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {

    #[test]
    fn pictures_are_cut_to_the_texture_limit() {
        let px = |w: usize, h: usize| -> Vec<u8> {
            (0..w * h)
                .flat_map(|i| [(i % 251) as u8, 0, 0, 255])
                .collect()
        };
        let (rgba, size, cut) = super::fit_texture(px(3, 4), [3, 4], 8);
        assert_eq!((size, cut, rgba.len()), ([3, 4], false, 48));
        // Too tall (the Render tab's crash): rows below the limit dropped.
        let (rgba, size, cut) = super::fit_texture(px(3, 10), [3, 10], 8);
        assert_eq!((size, cut), ([3, 8], true));
        assert_eq!(rgba, px(3, 8));
        // Too wide: each row keeps its left part.
        let (rgba, size, cut) = super::fit_texture(px(10, 2), [10, 2], 4);
        assert_eq!((size, cut), ([4, 2], true));
        assert_eq!(&rgba[..16], &px(10, 2)[..16]);
        assert_eq!(&rgba[16..20], &px(10, 2)[40..44]);
    }
    use super::*;

    #[test]
    fn decoder_transform_output_reads_base64_text_and_errors() {
        let reply = |output: &str, error: &str| pb::ExtensionCommandReply {
            output: output.into(),
            error: error.into(),
            ..Default::default()
        };
        // base64 "output" is decoded to bytes.
        assert_eq!(
            decoder_transform_output(&reply(r#"{"output":"aGVsbG8="}"#, "")).unwrap(),
            b"hello"
        );
        // "text" is taken as UTF-8 bytes.
        assert_eq!(
            decoder_transform_output(&reply(r#"{"text":"hi"}"#, "")).unwrap(),
            b"hi"
        );
        // A reported error wins.
        assert_eq!(
            decoder_transform_output(&reply(r#"{"output":"aGk="}"#, "boom")),
            Err("boom".into())
        );
        // Neither key, bad base64, and non-JSON are errors.
        assert!(decoder_transform_output(&reply(r#"{"other":1}"#, "")).is_err());
        assert!(decoder_transform_output(&reply(r#"{"output":"!!!"}"#, "")).is_err());
        assert!(decoder_transform_output(&reply("not json", "")).is_err());
    }

    #[test]
    fn error_codes() {
        let s = oxytalon_api::to_status(oxytalon_model::Error::new(
            oxytalon_model::ErrorCode::OutOfScope,
            "10.0.0.1 is not in scope",
        ));
        let e = ApiError::from_status(&s);
        assert_eq!(e.code, "out_of_scope");
        let e = ApiError::from_status(&Status::unavailable("gone"));
        assert_eq!(e.code, "unavailable");
        assert_eq!(e.to_string(), "[unavailable] gone");
        let e = ApiError::from_status(&Status::failed_precondition("x"));
        assert_eq!(e.code, "failed_precondition");
    }

    #[test]
    fn query_error_position() {
        let e = ApiError {
            code: "invalid_argument".into(),
            message: "invalid query at position 12: expected a value".into(),
        };
        assert_eq!(e.query_position(), Some(12));
        assert_eq!(ApiError::local("x").query_position(), None);
    }

    #[test]
    fn local_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let e = Endpoint::local(dir.path());
        assert!(e.can_start());
        assert!(e.local_project().unwrap().is_absolute());
        let b = Backend::new(|| {}).unwrap();
        // No daemon: an error with a code, not a panic.
        let err = b.block_on(e.connect(Keys::default())).unwrap_err();
        assert_eq!(err.code, "not_found");
    }

    #[test]
    fn remote_endpoint() {
        let env = |k: &str| match k {
            "OXYTALON_SSH" => Some("/opt/ssh/bin/ssh".to_string()),
            "OXYTALON_SSH_MODE" => Some("bridge".to_string()),
            "OXYTALON_REMOTE_BIN" => Some("/usr/local/bin/oxytalon".to_string()),
            _ => None,
        };
        let e = Endpoint::remote_from(" ssh://me@vps:2222/home/me/my proj ", None, env).unwrap();
        assert!(e.can_start());
        assert!(e.local_project().is_none());
        assert_eq!(e.label(), "ssh://me@vps:2222/home/me/my%20proj");
        let r = e.remote_project().unwrap();
        assert_eq!(r.ssh, Path::new("/opt/ssh/bin/ssh"));
        assert_eq!(r.mode, oxytalon_api::remote::SshMode::Bridge);
        assert_eq!(r.remote_bin, "/usr/local/bin/oxytalon");
        // The field in the app wins over the environment.
        let e = Endpoint::remote_from("ssh://vps/p", Some("/x/oxytalon"), env).unwrap();
        assert_eq!(e.remote_project().unwrap().remote_bin, "/x/oxytalon");
        let e = Endpoint::remote_from("ssh://vps/p", None, |_| None).unwrap();
        assert_eq!(e.remote_project().unwrap().remote_bin, "oxytalon");
        assert_eq!(e.entrance(), None);
        // A person of a team has no daemon to start and no project to make.
        let e = Endpoint::remote_from("ssh://bob@vps/tmp/oxytalon-1000/ab.sock", None, |_| None);
        let e = e.unwrap();
        assert_eq!(e.entrance(), Some("/tmp/oxytalon-1000/ab.sock"));
        assert!(!e.can_start());
        let err = Endpoint::remote_from("vps:/p", None, |_| None).unwrap_err();
        assert_eq!(err.code, "invalid_argument");
    }

    /// The endpoint is the one way to reach the daemon, and the app never
    /// opens files in the daemon's project directory: the CA comes from
    /// the `CaCertificate` RPC. Checked on the sources, so a later change
    /// that bypasses either fails here.
    #[test]
    fn no_direct_connect_and_no_project_files() {
        for (name, src) in [
            ("app.rs", include_str!("app.rs")),
            ("state.rs", include_str!("state.rs")),
            ("editor.rs", include_str!("editor.rs")),
            ("daemon.rs", include_str!("daemon.rs")),
            ("config.rs", include_str!("config.rs")),
            ("main.rs", include_str!("main.rs")),
        ] {
            assert!(
                !src.contains("api::connect"),
                "{name} dials the daemon directly"
            );
            for project_file in ["ca/ca.pem", "join(\"ca\")", "daemon.sock", "oxytalon.db"] {
                assert!(!src.contains(project_file), "{name} touches {project_file}");
            }
        }
        let me = include_str!("client.rs");
        let calls = me
            .matches(concat!("oxytalon_api::", "connect_with("))
            .count();
        assert_eq!(calls, 1, "only Endpoint::connect may call connect");
    }

    #[test]
    fn calls_without_a_daemon_report_an_error() {
        let b = Backend::new(|| {}).unwrap();
        b.status();
        match b.rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            Msg::Error { op, err } => {
                assert_eq!(op, "Status");
                assert_eq!(err.code, "unavailable");
            }
            _ => panic!("expected an error"),
        }
    }
}

#[cfg(test)]
mod ws_base_tests {
    use super::*;

    fn flow() -> pb::Flow {
        pb::Flow {
            id: 49,
            scheme: "https".into(),
            host: "example.net".into(),
            port: 443,
            http_version: "HTTP/1.1".into(),
            ..Default::default()
        }
    }

    fn msg(direction: &str, opcode: &str, payload: &str) -> pb::WsMessage {
        pb::WsMessage {
            direction: direction.into(),
            opcode: opcode.into(),
            payload: payload.as_bytes().to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn the_last_client_message_is_the_base() {
        let messages = vec![
            msg("to_server", "text", "first"),
            msg("to_client", "text", "echo: first"),
            msg("to_server", "ping", "hi"),
            msg("to_server", "text", "second"),
        ];
        let b = fuzz_ws_base_of_flow(49, &flow(), &messages).unwrap();
        assert_eq!(b.label, "connection #49's last client message");
        assert_eq!(b.url, "wss://example.net:443");
        assert_eq!(b.request, b"second");
    }

    #[test]
    fn a_connection_without_client_messages_is_refused() {
        let messages = vec![msg("to_client", "text", "hello")];
        assert!(fuzz_ws_base_of_flow(49, &flow(), &messages).is_err());
    }
}

fn org_json(json: &str, what: &str) -> Result<serde_json::Value, ApiError> {
    serde_json::from_str(json).map_err(|e| ApiError::local(format!("{what}: {e}")))
}

fn compare_report(r: &pb::CompareReply) -> Result<oxytalon_compare::Report, ApiError> {
    serde_json::from_str(&r.report_json).map_err(|e| ApiError::local(format!("report: {e}")))
}

/// A page for [`Backend::render_page`].
pub struct RenderJob {
    pub body: Vec<u8>,
    pub base_url: String,
    pub charset: Option<String>,
    pub xhtml: bool,
    /// `network` is set from `resources`.
    pub options: oxytalon_browser::snapshot::Options,
    /// Load resources through the project's proxy.
    pub resources: bool,
    pub daemon_is_local: bool,
    /// Keep at least this many rows (the pane's height).
    pub min_rows: usize,
    /// The largest texture side the renderer takes (`max_texture_side`):
    /// a taller or wider picture is cut to it, never handed to egui.
    pub max_side: usize,
}

/// Cut an RGBA picture to at most `max_side` pixels each way (top left
/// kept), so it can be a texture: egui refuses (and the GPU cannot hold) a
/// larger one. Returns the pixels, their size and whether anything was cut.
pub fn fit_texture(
    rgba: Vec<u8>,
    size: [usize; 2],
    max_side: usize,
) -> (Vec<u8>, [usize; 2], bool) {
    let [w, h] = size;
    let max_side = max_side.max(1);
    if w <= max_side && h <= max_side {
        return (rgba, size, false);
    }
    let (nw, nh) = (w.min(max_side), h.min(max_side));
    let out = if nw == w {
        let mut rgba = rgba;
        rgba.truncate(w * nh * 4);
        rgba
    } else {
        let mut out = Vec::with_capacity(nw * nh * 4);
        for row in rgba.chunks_exact(w * 4).take(nh) {
            out.extend_from_slice(&row[..nw * 4]);
        }
        out
    };
    (out, [nw, nh], true)
}

/// A `GetFindingAttachment` reply as a picture: only PNG images draw.
pub fn picture_of(v: &serde_json::Value, max_side: usize) -> Result<Rendered, String> {
    let media = v["attachment"]["media_type"].as_str().unwrap_or_default();
    if media != "image/png" {
        return Err(format!("{media} attachments are not drawn"));
    }
    let png = oxytalon_codec::run(
        oxytalon_codec::Op::decode(oxytalon_codec::Codec::Base64),
        v["data"].as_str().unwrap_or_default().as_bytes(),
    )
    .map_err(|e| format!("the attachment is not base64: {e}"))?
    .bytes;
    decode_png(&png, max_side)
}

fn decode_png(png: &[u8], max_side: usize) -> Result<Rendered, String> {
    let icon = eframe::icon_data::from_png_bytes(png)
        .map_err(|e| format!("the picture does not decode: {e}"))?;
    let size = [icon.width as usize, icon.height as usize];
    let (rgba, size, cut) = fit_texture(icon.rgba, size, max_side);
    Ok(Rendered { size, rgba, cut })
}

/// A picture from the clipboard as a PNG file.
pub fn png_of(image: &egui::ColorImage) -> Result<Vec<u8>, String> {
    use eframe::icon_data::IconDataExt;
    let [width, height] = image.resolution().map(|s| s as u32);
    if width == 0 || height == 0 {
        return Err("the picture is empty".into());
    }
    let rgba = image
        .pixels()
        .iter()
        .flat_map(egui::Color32::to_srgba_unmultiplied)
        .collect();
    egui::IconData {
        rgba,
        width,
        height,
    }
    .to_png_bytes()
}

/// A drawn page: RGBA pixels, `[width, height]`, and whether the page went
/// on below the picture.
pub struct Rendered {
    pub size: [usize; 2],
    pub rgba: Vec<u8>,
    pub cut: bool,
}

async fn render_job(client: Option<Client>, mut job: RenderJob) -> Result<Rendered, String> {
    use oxytalon_browser::snapshot;
    if job.resources {
        let mut c = client.ok_or("loading resources needs the daemon's proxy: not connected")?;
        let (reported, _) = oxytalon_browser::ensure_proxy(&mut c)
            .await
            .map_err(|e| e.message)?;
        let addr = oxytalon_browser::proxy_addr(&reported, job.daemon_is_local).map_err(|e| {
            format!(
                "{} (resources load only through a proxy on this machine; switch Load resources off)",
                e.message
            )
        })?;
        let ca = c
            .ca_certificate(pb::CaCertificateRequest {})
            .await
            .map_err(|s| ApiError::from(s).message)?
            .into_inner();
        let key: [u8; 32] = ca
            .leaf_spki_sha256
            .as_slice()
            .try_into()
            .map_err(|_| "the daemon did not send its leaf key hash".to_string())?;
        job.options.network = snapshot::Network::Proxy {
            addr,
            leaf_spki_sha256: key,
        };
    }
    tokio::task::spawn_blocking(move || {
        let page = snapshot::Page {
            body: &job.body,
            base_url: Some(&job.base_url),
            charset: job.charset.as_deref(),
            xhtml: job.xhtml,
        };
        let png = snapshot::render(&page, &job.options).map_err(|e| e.message)?;
        let icon = eframe::icon_data::from_png_bytes(&png)
            .map_err(|e| format!("the browser's picture does not decode: {e}"))?;
        let (w, h) = (icon.width as usize, icon.height as usize);
        let mut rgba = icon.rgba;
        let rows = snapshot::content_rows(&rgba, w, job.min_rows.min(h));
        rgba.truncate(w * rows * 4);
        let (rgba, size, cropped) = fit_texture(rgba, [w, rows], job.max_side);
        Ok(Rendered {
            size,
            rgba,
            // Content down to the last row: the page probably goes on.
            cut: cropped || rows == h && h > job.min_rows,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}
