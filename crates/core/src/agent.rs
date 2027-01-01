//! Agents: the policy that decides what an `agent:*` actor may do, its
//! budgets, the kill switch, and the approval queue.
//!
//! Every call that sends traffic or changes state goes through
//! [`Engine::perform`], whoever the actor is. For people it runs at once. For
//! an agent the project's policy decides: `ask` holds the action as a
//! pending [`Approval`] until a person approves or rejects it; `auto` runs it
//! if the agent is within its budget. The kill switch refuses every agent
//! call. Read-only calls never need approval.
//!
//! Approval never widens scope: an approved action runs through the same
//! code as a person's, so an out-of-scope send is still refused by the
//! connector, and recorded.
//!
//! The actor is self-declared on the local socket (which already grants the
//! owner's rights). Attribution is for the record, not a security boundary,
//! until tokens with roles arrive (phase 6).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use oxytalon_model::text::visible_line;
use oxytalon_model::{Error, ErrorCode, Origin, Role};
use oxytalon_store::{
    MatchReplaceRule, ReplaySession, RuleSpec, SessionRef, WsMatchReplaceRule, now_ms,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::active::ActiveSpec;
use crate::agent_names::{Standing, hosts_of};
use crate::jobs::{FuzzSpec, JobOp, JobSource, RaceSpec};
use crate::lock;
use crate::replay::{
    ReplayEdit, ReplaySendOptions, ReplaySendResult, ReplaySettings, ReplaySource,
};
use crate::session::{CheckRun, MacroRun, SessionChange, SessionProfile, SessionSel, describe_use};
use crate::{Engine, EventKind, HeldItem, InterceptSettings};
use oxytalon_session::ProfileConfig;
use oxytalon_store::JobRecord;

/// Settings key of the agent policy.
pub const POLICY_KEY: &str = "agent.policy";
/// The default hourly budget of sends per agent.
pub const DEFAULT_MAX_REQUESTS_PER_HOUR: u32 = 100;
/// How many decided approvals are kept in memory for `ListApprovals`.
pub const KEEP_DECIDED: usize = 500;
const HOUR_MS: i64 = 3_600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    /// Every sending or state-changing action waits for a person.
    #[default]
    Ask,
    /// Allowed without asking, within scope and budget.
    Auto,
}

impl PolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyMode::Ask => "ask",
            PolicyMode::Auto => "auto",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "ask" => Ok(PolicyMode::Ask),
            "auto" => Ok(PolicyMode::Auto),
            other => Err(Error::invalid(format!(
                "unknown agent policy mode {other:?}; use ask or auto"
            ))),
        }
    }
}

/// The project's agent policy, stored in the project (setting
/// [`POLICY_KEY`]). Only a person can change it; every change is audited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPolicy {
    pub mode: PolicyMode,
    /// Sends (requests put on the wire) per agent name in any rolling hour.
    /// 0 means no limit.
    pub max_requests_per_hour: u32,
    /// The folder an agent may import API descriptions from without asking
    /// (on the machine its MCP server runs on). Any other file needs a
    /// person's approval, in every mode.
    #[serde(default)]
    pub import_dir: Option<String>,
    /// The kill switch: every agent call is refused.
    pub stopped: bool,
    pub stopped_by: Option<String>,
    pub stopped_ms: Option<i64>,
    pub stop_reason: Option<String>,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            mode: PolicyMode::Ask,
            max_requests_per_hour: DEFAULT_MAX_REQUESTS_PER_HOUR,
            import_dir: None,
            stopped: false,
            stopped_by: None,
            stopped_ms: None,
            stop_reason: None,
        }
    }
}

/// The policy with each agent's use of its budget.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyView {
    #[serde(flatten)]
    pub policy: AgentPolicy,
    /// Sends per agent in the last hour, by actor (`agent:NAME`), sorted.
    pub usage: Vec<(String, u32)>,
}

/// How an action is treated for agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    /// Puts a request on the wire; counts against the budget.
    Send,
    /// Changes state (rules, the intercept queue, sessions).
    Change,
    /// Stops or pauses the caller's own job: it only reduces traffic, so
    /// it never waits for a person (the kill switch still refuses it).
    Halt,
}

/// What the policy says about one agent action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Run it now.
    Run,
    /// Hold it for a person.
    Ask,
    /// Refuse it, with the reason the agent sees.
    Refuse(String),
}

/// The policy decision, without side effects. `used` is how many sends the
/// agent made in the last hour.
pub fn verdict(policy: &AgentPolicy, class: ActionClass, used: u32) -> Verdict {
    verdict_for(policy, class, used, 1)
}

/// [`verdict`] for an action that sends `cost` requests (a job sends many;
/// the budget counts them all up front).
pub fn verdict_for(policy: &AgentPolicy, class: ActionClass, used: u32, cost: u64) -> Verdict {
    if policy.stopped {
        return Verdict::Refuse(stopped_message(policy));
    }
    let max = u64::from(policy.max_requests_per_hour);
    if class == ActionClass::Send && max != 0 && u64::from(used).saturating_add(cost) > max {
        return Verdict::Refuse(if cost > 1 {
            format!(
                "budget exceeded: this job plans {cost} requests and {used} of {max} were used in the last hour; lower max_requests, wait, or ask the tester to raise the budget"
            )
        } else {
            format!(
                "budget exhausted: {used} of {max} requests in the last hour; wait, or ask the tester to raise the budget"
            )
        });
    }
    if class == ActionClass::Halt {
        return Verdict::Run;
    }
    match policy.mode {
        PolicyMode::Ask => Verdict::Ask,
        PolicyMode::Auto => Verdict::Run,
    }
}

fn stopped_message(p: &AgentPolicy) -> String {
    let mut m = String::from("agents are stopped (kill switch)");
    if let Some(by) = &p.stopped_by {
        m.push_str(&format!(" by {by}"));
    }
    if let Some(r) = p.stop_reason.as_deref().filter(|r| !r.is_empty()) {
        m.push_str(&format!(": {r}"));
    }
    m
}

/// Refuse a call that decides for the whole project (scope, engagements, the
/// proxy listener, the agent policy, approval decisions, what the daemon's
/// computer runs): only its owner and a lead may make it.
pub fn human_only(actor: &Origin, what: &str) -> Result<(), Error> {
    person_only(actor, Role::Lead, what)
}

/// Refuse a call that only a person may make, and of the project's people
/// only those with the role `needs` or a higher one.
pub fn person_only(actor: &Origin, needs: Role, what: &str) -> Result<(), Error> {
    match actor {
        a if lock::is_locked(a) => Err(lock::needed(what)),
        Origin::Agent(_) => Err(Error::permission_denied(format!(
            "agents cannot {what}; ask the tester"
        ))),
        Origin::Member { role, .. } if *role < needs => Err(below(*role, needs, what)),
        _ => Ok(()),
    }
}

/// Why somebody with `role` may not do what `needs` a higher one.
pub fn below(role: Role, needs: Role, what: &str) -> Error {
    Error::permission_denied(format!(
        "a {role} cannot {what}: that needs the role {needs} in this project"
    ))
}

/// How a [`Action::ReplayCreate`] builds the new session.
#[derive(Debug, Clone)]
pub enum ReplayCreateSource {
    /// From a flow id or raw request bytes.
    Build(ReplaySource),
    /// From a pasted URL or `curl` command (only read, nothing run).
    Text(String),
}

/// A sending or state-changing call, as data, so it can wait for approval
/// and then run exactly as requested.
#[derive(Debug, Clone)]
pub enum Action {
    /// Send a replay session. When held for approval, the session's target
    /// and request bytes are copied: the approved send uses that copy, not
    /// whatever the session holds by then.
    ReplaySend {
        session: String,
        opts: ReplaySendOptions,
        snapshot: Option<Box<ReplaySession>>,
    },
    ReplayDelete {
        session: String,
    },
    /// Open a closed session again; empty is the one closed last.
    ReplayReopen {
        session: String,
    },
    /// Create a replay session. Held for approval under `ask` like any other
    /// change: an agent must not stage a request a person will send without
    /// the person seeing it first.
    ReplayCreate {
        name: Option<String>,
        source: ReplayCreateSource,
        collection: String,
    },
    /// Edit an existing replay session. The `edit` is copied into the
    /// approval, so the person sees (and approves) the exact new request, not
    /// whatever the session holds by the time they look.
    ReplayUpdate {
        session: String,
        edit: Box<ReplayEdit>,
    },
    /// Set the project-wide replay defaults (redirect following and the rest).
    ReplayDefaultsSet(Box<ReplaySettings>),
    InterceptSet(InterceptSettings),
    InterceptForward {
        id: u64,
        raw: Option<Vec<u8>>,
        update_content_length: bool,
        /// `raw` holds a decoded body: it is sent without
        /// `Content-Encoding` and with `Content-Length` set.
        decoded: bool,
        /// Hold the response to this request too.
        hold_response: bool,
    },
    InterceptDrop {
        id: u64,
    },
    RuleAdd(RuleSpec),
    RuleUpdate {
        id: i64,
        spec: RuleSpec,
    },
    RuleMove {
        id: i64,
        position: u32,
    },
    RuleDelete {
        id: i64,
    },
    WsRuleAdd(oxytalon_store::WsRuleSpec),
    WsRuleUpdate {
        id: i64,
        spec: oxytalon_store::WsRuleSpec,
    },
    WsRuleMove {
        id: i64,
        position: u32,
    },
    WsRuleDelete {
        id: i64,
    },
    /// Start a fuzz job. When held for approval, its source is resolved to
    /// the target and bytes the person sees.
    FuzzStart(Box<FuzzSpec>),
    /// Continue a fuzz job that ended before it tested every request: send
    /// the requests without a result and those that ended throttled or
    /// unreachable. The cost is what is left.
    FuzzContinue {
        id: i64,
    },
    /// Start a race. Resolved like `FuzzStart` when held.
    RaceStart(Box<RaceSpec>),
    /// Start a Turbo Intruder-style scripted attack. When held, its source is
    /// resolved to the bytes the person sees; the cost is the script's
    /// request cap (its `maxRequests`).
    ScriptAttackStart(Box<crate::script::ScriptSpec>),
    /// Start a crawl. Resolved like other jobs when held: the person
    /// approves the seeds, scope and limits.
    CrawlStart(Box<crate::crawl::CrawlSpec>),
    /// Start a browser crawl. The budget counts its request cap; the
    /// approval shows the seeds, the limits and the do-not-click list.
    BrowserCrawlStart(Box<crate::browser_crawl::BrowserCrawlSpec>),
    /// Start a DOM security scan (the `dom` module). The budget counts its
    /// request cap; the approval shows the URLs and limits.
    DomScanStart(Box<crate::dom_scan::DomScanSpec>),
    /// Start a content discovery. The budget counts its request cap; the
    /// approval shows the URLs, lists, depth, cap and rate.
    DiscoverStart(Box<crate::discover::DiscoverSpec>),
    /// Start Param Miner on endpoints. The budget counts its request cap;
    /// the approval shows the endpoints, names and caps.
    MineStart(Box<crate::mine::MineSpec>),
    /// Start a sequencer capture: send one request many times and analyse
    /// the tokens it issues. Resolved like `FuzzStart` when held.
    SequencerCapture(Box<crate::sequencer::CaptureSpec>),
    /// Start an active scan. The budget counts the estimated requests; the
    /// approval shows the targets, policy and estimate, and flags when the
    /// policy includes intrusive rules (the agent must opt in to those).
    ActiveScanStart(Box<ActiveSpec>),
    /// Start an OAuth `redirect_uri` validation scan (the Auth workbench). The
    /// budget counts its probe count; the approval shows the endpoint, the
    /// candidate set and the marker host.
    OAuthRedirectStart(Box<crate::oauth_redirect::OauthRedirectSpec>),
    /// Probe a stored API's server for endpoints it does not document.
    ApiUndocumentedStart(Box<crate::api_undocumented::ApiUndocumentedSpec>),
    /// Run the bounded GraphQL checks (and, opt-in, the mutation
    /// authorization probe) on an endpoint.
    GraphqlScanStart(Box<crate::graphql_scan::GraphqlScanSpec>),
    /// Fetch a gRPC server's schemas with server reflection.
    GrpcReflectStart(Box<crate::grpc_reflect::GrpcReflectSpec>),
    /// Run the authorization matrix of a stored API.
    ApiAuthzStart(Box<crate::api_authz::ApiAuthzSpec>),
    /// Confirm chosen CVEs against the target with the checks linked to them.
    VulnConfirmStart(Box<crate::vuln_confirm::ConfirmReq>),
    /// Fetch a short list of version-revealing files and fingerprint them.
    VersionProbeStart(Box<crate::vuln_probe::VersionProbeReq>),
    /// Set or clear the authorization policy of a stored API.
    ApiAuthzPolicySet {
        api: i64,
        policy: Option<oxytalon_apimodel::authz::Policy>,
    },
    /// Start an HTTP request-smuggling scan (the `smuggler` module). A
    /// Send-class action: its cost is the probe estimate, and the crafted
    /// requests only ever travel on the scanner's own connection.
    SmuggleScanStart(Box<crate::smuggle::SmuggleSpec>),
    /// Start a file-upload scan (the `upload` module). A Send-class action: its
    /// cost is the probe estimate. A filter bypass is reported only as
    /// tentative until an out-of-band callback keyed to the uploaded file
    /// confirms execution, XXE or SSRF.
    UploadScanStart(Box<crate::upload::UploadSpec>),
    /// Fetch the source maps scripts reference (JS Miner). A Send-class
    /// action: its cost is one request per map URL, and the URLs are fixed
    /// when it is held.
    JsMapFetch(Box<crate::jsmap_fetch::JsMapFetchSpec>),
    /// Fetch the script files that captured scripts load only later (JS
    /// Miner). A Send-class action: its cost is the whole budget when the
    /// job follows what it fetches, else one request per script; the first
    /// URLs are fixed when it is held.
    JsChunkFetch(Box<crate::jschunk_fetch::JsChunkFetchSpec>),
    /// Retest recorded findings (scanner verification). A Send-class
    /// action: its cost is the planned requests, the findings are fixed
    /// when it is held, and with `mark_fixed` it also changes statuses
    /// (the approval says so).
    RetestStart(Box<crate::retest::RetestSpec>),
    /// Replay flows under test identities and flag broken access control.
    /// A Send-class action: its cost is one request per flow per identity
    /// (plus the baseline).
    AccessScan(Box<crate::access::AccessSpec>),
    /// Replay one request under several identities and compare the
    /// responses (Comparer). Resolved like `FuzzStart` when held; its cost
    /// is every send.
    CompareIdentities(Box<crate::compare::IdentitySpec>),
    /// Start a horizontal IDOR check: replay one request as other identities
    /// with their own object ids in its slots. Resolved like `AccessScan`.
    HorizontalScan(Box<crate::access::HorizontalSpec>),
    /// Start a vertical privilege check: replay one request as lower
    /// identities, as-is and with other verbs.
    VerticalScan(Box<crate::access::VerticalSpec>),
    /// Open a new WebSocket connection from a stored handshake and send
    /// messages on it. When planned, the handshake is resolved: the
    /// approved replay sends what the person saw.
    WsReplay(Box<crate::ws::WsReplaySpec>),
    /// Start a template scan. Planned when asked for: the person approves
    /// the templates, targets and estimate that run.
    TemplateScanStart(Box<crate::templates::TemplateScanSpec>),
    /// Replace the project's template directories (setting `templates.dirs`),
    /// so an agent's template scans can use templates the tester has on
    /// the daemon's machine. The approval shows the old and new lists.
    TemplateDirsSet {
        dirs: Vec<std::path::PathBuf>,
    },
    /// Look a name new to the project up and check its scope. Held even in
    /// policy `auto` unless a scope rule covers the name.
    ScopeCheck {
        host: String,
        port: u16,
        path: Option<String>,
    },
    /// Import API descriptions read from `files`, outside the folder the
    /// agent policy opens. Always held: a file on the tester's machine may
    /// be anything. The bytes are those read when the agent asked, and the
    /// agent sees nothing of them before a person approves.
    ApiImport {
        spec: Box<crate::import::ImportSpec>,
        files: Vec<String>,
    },
    JobControl {
        id: i64,
        op: JobOp,
    },
    /// Triage a finding.
    FindingSetStatus {
        id: i64,
        status: oxytalon_model::FindingStatus,
        note: Option<String>,
    },
    /// Record a finding by hand.
    FindingAdd(Box<crate::manual_finding::RecordFinding>),
    /// Change a finding recorded by hand.
    FindingEdit(Box<crate::manual_finding::EditFinding>),
    /// Remove finished jobs and their results; `None` removes every
    /// finished job (the caller's own, for an agent).
    JobsDelete {
        ids: Option<Vec<i64>>,
    },
    /// Delete an Organizer item (what it saved stays).
    OrganizerDelete {
        id: i64,
    },
    /// Delete an Organizer collection (its items stay).
    OrganizerDeleteCollection {
        name: String,
    },
    /// Change what a note says, is called or is filed under. Writing a new
    /// note and adding to one are not actions: they lose nothing.
    NoteEdit {
        id: i64,
        edit: oxytalon_store::notes::NoteEdit,
    },
    NoteDelete {
        id: i64,
    },
    /// Replace the Highlighter's rules.
    HighlightRulesSet(Vec<oxytalon_highlight::Rule>),
    /// Replace the findings' suppression rules (applied to every stored
    /// finding).
    SuppressRulesSet(Vec<oxytalon_store::SuppressRule>),
    /// Replace the interception rule tables.
    InterceptRulesSet(crate::intercept_rules::InterceptRules),
    /// Leave a host or file extension out of what intercept holds.
    InterceptSkip(crate::intercept_rules::Skip),
    /// Forward (unchanged) or drop several held messages.
    InterceptRelease {
        ids: Vec<u64>,
        drop: bool,
    },
    /// Enable or disable a passive check.
    CheckSet {
        id: String,
        enabled: bool,
    },
    /// Switch a built-in module on or off in this project.
    ModuleSet {
        id: String,
        enabled: bool,
    },
    /// Load (enable) or unload (disable) an installed extension.
    ExtensionSet {
        id: String,
        enabled: bool,
    },
    /// Run an extension command. Its class comes from the manifest's risk,
    /// fixed (with the component's hash) before the policy is asked.
    ExtensionCommand(Box<crate::extensions::ExtCommandSpec>),
    /// Create, change or delete a session profile.
    SessionChange {
        profile: String,
        change: SessionChange,
    },
    /// Run a session profile's macro now. When held, the profile's
    /// definition is copied: the approved run sends what the person saw.
    SessionMacroRun {
        profile: String,
        macro_name: String,
        snapshot: Option<Box<ProfileConfig>>,
    },
    /// Run a session profile's session check now (and with `relogin` its
    /// login macro when it says logged out). Copied like a macro run.
    SessionCheckRun {
        profile: String,
        relogin: bool,
        snapshot: Option<Box<ProfileConfig>>,
    },
    /// Run a workflow that sends. When planned, its definition is fixed:
    /// the approved run is the one the person saw. Cost = `max_sends`.
    WorkflowRun(Box<crate::workflows::WorkflowRunSpec>),
    /// Save (create or replace) a workflow definition.
    WorkflowSave(Box<oxytalon_workflow::Workflow>),
    /// Delete a saved workflow.
    WorkflowDelete {
        name: String,
    },
    /// Copy a built-in workflow into the saved set (optionally renamed).
    WorkflowCopy {
        name: String,
        save_as: Option<String>,
    },
    /// Delete a stored API model (its import and seed flows stay).
    ApiDelete {
        id: i64,
    },
    /// Build an API model from captured traffic (sends nothing).
    ApiInfer(Box<crate::api_infer::InferApiSpec>),
    /// Run a playbook: a chain of jobs (crawl, discover, mine, scan, report)
    /// that passes targets forward. A Send-class action whose cost is the
    /// summed worst-case request cap of every step; the children then run
    /// without asking again. When held, the step list is fixed.
    PlaybookStart(Box<crate::playbook::PlaybookSpec>),
}

impl Action {
    /// The lowest role of the project with which a person may do this, and so
    /// have an agent of theirs do it: what the API asks of people themselves
    /// for the calls that end here.
    fn needs(&self) -> Role {
        match self {
            Action::ModuleSet { .. }
            | Action::ExtensionSet { .. }
            | Action::TemplateDirsSet { .. } => Role::Lead,
            _ => Role::Tester,
        }
    }

    /// Whether a person decides on this in every policy mode: what hides a
    /// finding, stops a check, switches features or deletes work. A target's
    /// text could talk an agent into it, and the person would not notice.
    fn always_asks(&self) -> bool {
        use oxytalon_model::FindingStatus;
        match self {
            Action::FindingSetStatus { status, .. } => {
                matches!(status, FindingStatus::FalsePositive | FindingStatus::Fixed)
            }
            Action::RetestStart(spec) => spec.mark_fixed,
            Action::CheckSet { enabled, .. } => !enabled,
            Action::SuppressRulesSet(_)
            | Action::ModuleSet { .. }
            | Action::ExtensionSet { .. }
            | Action::JobsDelete { .. }
            | Action::ReplayDelete { .. }
            | Action::OrganizerDelete { .. }
            | Action::OrganizerDeleteCollection { .. }
            | Action::NoteDelete { .. }
            | Action::ApiDelete { .. }
            | Action::WorkflowDelete { .. } => true,
            // So does rewriting a finding somebody recorded.
            Action::FindingEdit(_) => true,
            // Replacing a note's text loses what a person wrote there.
            Action::NoteEdit { edit, .. } => edit.body.is_some(),
            Action::ApiAuthzPolicySet { policy, .. } => policy.is_none(),
            Action::SessionChange { change, .. } => matches!(change, SessionChange::Delete),
            _ => false,
        }
    }

    pub fn class(&self) -> ActionClass {
        match self {
            Action::ReplaySend { .. }
            | Action::FuzzStart(_)
            | Action::FuzzContinue { .. }
            | Action::RaceStart(_)
            | Action::ScriptAttackStart(_)
            | Action::ActiveScanStart(_)
            | Action::OAuthRedirectStart(_)
            | Action::ApiUndocumentedStart(_)
            | Action::GraphqlScanStart(_)
            | Action::GrpcReflectStart(_)
            | Action::ApiAuthzStart(_)
            | Action::VulnConfirmStart(_)
            | Action::VersionProbeStart(_)
            | Action::SmuggleScanStart(_)
            | Action::UploadScanStart(_)
            | Action::JsMapFetch(_)
            | Action::JsChunkFetch(_)
            | Action::RetestStart(_)
            | Action::CrawlStart(_)
            | Action::BrowserCrawlStart(_)
            | Action::DomScanStart(_)
            | Action::DiscoverStart(_)
            | Action::MineStart(_)
            | Action::SequencerCapture(_)
            | Action::AccessScan(_)
            | Action::CompareIdentities(_)
            | Action::HorizontalScan(_)
            | Action::VerticalScan(_)
            | Action::WsReplay(_)
            | Action::TemplateScanStart(_)
            | Action::SessionMacroRun { .. }
            | Action::SessionCheckRun { .. }
            | Action::PlaybookStart(_)
            | Action::WorkflowRun(_) => ActionClass::Send,
            Action::ExtensionCommand(spec)
                if spec.risk() == Some(oxytalon_ext::manifest::Risk::Send) =>
            {
                ActionClass::Send
            }
            Action::JobControl {
                op: JobOp::Pause | JobOp::Cancel,
                ..
            } => ActionClass::Halt,
            _ => ActionClass::Change,
        }
    }

    /// The module whose calls this is: refused while that module is off.
    pub fn module(&self) -> Option<&'static str> {
        Some(match self {
            Action::ActiveScanStart(_) => "scanner.active",
            Action::OAuthRedirectStart(_) => "auth",
            Action::ApiUndocumentedStart(_) => crate::apis::MODULE,
            Action::GraphqlScanStart(_) => crate::apis::MODULE,
            Action::GrpcReflectStart(_) => crate::apis::MODULE,
            Action::ApiAuthzStart(_) => crate::apis::MODULE,
            Action::VulnConfirmStart(_) => crate::vuln::MODULE,
            Action::VersionProbeStart(_) => crate::vuln::MODULE,
            Action::ApiAuthzPolicySet { .. } => crate::apis::MODULE,
            Action::SmuggleScanStart(_) => crate::smuggle::MODULE,
            Action::UploadScanStart(_) => crate::upload::MODULE,
            Action::JsMapFetch(_) | Action::JsChunkFetch(_) => crate::jsminer::MODULE,
            Action::CrawlStart(_) => "crawl",
            Action::BrowserCrawlStart(_) => crate::browser_crawl::MODULE,
            Action::DomScanStart(_) => crate::dom_scan::MODULE,
            Action::DiscoverStart(_) => "discover",
            Action::MineStart(_) => "discover",
            Action::ScriptAttackStart(_) => "fuzzer",
            Action::SequencerCapture(_) => "sequencer",
            Action::CompareIdentities(_) => "compare",
            Action::TemplateScanStart(_) => "checks",
            Action::TemplateDirsSet { .. } => "checks",
            Action::CheckSet { .. } => "scanner.passive",
            Action::HighlightRulesSet(_) => crate::highlight::MODULE,
            Action::ApiDelete { .. } => crate::apis::MODULE,
            Action::ApiInfer(_) => crate::apis::MODULE,
            _ => return None,
        })
    }

    /// The audit-style name: `replay.send`, `rule.add`...
    pub fn kind(&self) -> &'static str {
        match self {
            Action::ReplaySend { .. } => "replay.send",
            Action::ReplayDelete { .. } => "replay.delete",
            Action::ReplayReopen { .. } => "replay.reopen",
            Action::ReplayCreate { .. } => "replay.create",
            Action::ReplayUpdate { .. } => "replay.update",
            Action::ReplayDefaultsSet(_) => "replay.defaults",
            Action::InterceptSet(_) => "intercept.set",
            Action::InterceptForward { raw: Some(_), .. } => "intercept.forward_edited",
            Action::InterceptForward { .. } => "intercept.forward",
            Action::InterceptDrop { .. } => "intercept.drop",
            Action::RuleAdd(_) => "match_replace.add",
            Action::RuleUpdate { .. } => "match_replace.update",
            Action::RuleMove { .. } => "match_replace.move",
            Action::RuleDelete { .. } => "match_replace.delete",
            Action::WsRuleAdd(_) => "ws_match_replace.add",
            Action::WsRuleUpdate { .. } => "ws_match_replace.update",
            Action::WsRuleMove { .. } => "ws_match_replace.move",
            Action::WsRuleDelete { .. } => "ws_match_replace.delete",
            Action::FuzzStart(_) => "fuzz.start",
            Action::FuzzContinue { .. } => "fuzz.continue",
            Action::RaceStart(_) => "race.start",
            Action::ScriptAttackStart(_) => "script.start",
            Action::ActiveScanStart(_) => "active.start",
            Action::OAuthRedirectStart(_) => "oauth_redirect.start",
            Action::ApiUndocumentedStart(_) => "api_undocumented.start",
            Action::GraphqlScanStart(_) => "graphql_scan.start",
            Action::GrpcReflectStart(_) => "grpc_reflect.start",
            Action::ApiAuthzStart(_) => "api_authz.start",
            Action::VulnConfirmStart(_) => "confirm.start",
            Action::VersionProbeStart(_) => "vuln_probe.start",
            Action::ApiAuthzPolicySet { .. } => "api.authz.policy.set",
            Action::SmuggleScanStart(_) => "smuggle.start",
            Action::UploadScanStart(_) => "upload.start",
            Action::JsMapFetch(_) => "jsmap.fetch.start",
            Action::JsChunkFetch(_) => "jschunk.fetch.start",
            Action::RetestStart(_) => "retest.start",
            Action::CrawlStart(_) => "crawl.start",
            Action::BrowserCrawlStart(_) => "browser_crawl.start",
            Action::DomScanStart(_) => "dom_scan.start",
            Action::DiscoverStart(_) => "discover.start",
            Action::MineStart(_) => "mine.start",
            Action::SequencerCapture(_) => "sequencer.start",
            Action::AccessScan(_) => "access.scan",
            Action::CompareIdentities(_) => "compare.identities",
            Action::HorizontalScan(_) => "access.horizontal",
            Action::VerticalScan(_) => "access.vertical",
            Action::WsReplay(_) => "ws.replay",
            Action::TemplateScanStart(_) => "template_scan.start",
            Action::TemplateDirsSet { .. } => "templates.dirs.set",
            Action::ScopeCheck { .. } => "scope.check",
            Action::ApiImport { .. } => "api.import",
            Action::JobControl {
                op: JobOp::Pause, ..
            } => "job.pause",
            Action::JobControl {
                op: JobOp::Resume, ..
            } => "job.resume",
            Action::JobControl {
                op: JobOp::Cancel, ..
            } => "job.cancel",
            Action::FindingSetStatus { .. } => "finding.set_status",
            Action::FindingAdd(_) => "finding.create",
            Action::FindingEdit(_) => "finding.update",
            Action::JobsDelete { .. } => "job.delete",
            Action::OrganizerDelete { .. } => "organizer.delete",
            Action::OrganizerDeleteCollection { .. } => "organizer.collection.delete",
            Action::NoteEdit { .. } => "note.update",
            Action::NoteDelete { .. } => "note.delete",
            Action::HighlightRulesSet(_) => "highlight.rules.set",
            Action::SuppressRulesSet(_) => "findings.suppress.set",
            Action::InterceptRulesSet(_) => "intercept.rules.set",
            Action::InterceptSkip(_) => "intercept.rules.skip",
            Action::InterceptRelease { drop: true, .. } => "intercept.drop_many",
            Action::InterceptRelease { .. } => "intercept.forward_many",
            Action::CheckSet { enabled: true, .. } => "scan.check.enable",
            Action::CheckSet { .. } => "scan.check.disable",
            Action::ModuleSet { .. } => "modules.set",
            Action::ExtensionSet { enabled: true, .. } => "extension.enable",
            Action::ExtensionSet { .. } => "extension.disable",
            Action::ExtensionCommand(_) => "extension.command",
            Action::SessionChange { change, .. } => change.kind(),
            Action::SessionMacroRun { .. } => "session.macro.run",
            Action::SessionCheckRun { .. } => "session.check.run",
            Action::WorkflowRun(_) => "workflow.run",
            Action::WorkflowSave(_) => "workflow.save",
            Action::WorkflowDelete { .. } => "workflow.delete",
            Action::WorkflowCopy { .. } => "workflow.save",
            Action::ApiDelete { .. } => "api.delete",
            Action::ApiInfer(_) => "api.infer",

            Action::PlaybookStart(_) => "playbook.start",
        }
    }
}

/// The result of an action that ran.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Outcome {
    ReplaySent(Box<ReplaySendResult>),
    ReplayDeleted(ReplaySession),
    ReplayReopened(ReplaySession),
    Intercept(InterceptSettings),
    /// A held message was forwarded or dropped.
    Released(HeldItem),
    ReleasedMany(crate::hooks::ReleasedMany),
    Rule(MatchReplaceRule),
    Rules {
        rules: Vec<MatchReplaceRule>,
    },
    RuleDeleted {
        id: i64,
    },
    WsRule(WsMatchReplaceRule),
    WsRules {
        rules: Vec<WsMatchReplaceRule>,
    },
    WsRuleDeleted {
        id: i64,
    },
    /// A job was started, paused, resumed or cancelled.
    Job(Box<JobRecord>),
    Finding(Box<oxytalon_store::Finding>),
    Check(Box<crate::scan::CheckView>),
    Highlight(Box<crate::highlight::HighlightRules>),
    Suppress(Box<crate::suppress::SuppressRules>),
    TemplateSettings(Box<crate::templates::TemplateSettings>),
    ScopeChecked(Box<oxytalon_net::Resolution>),
    Imported(Box<crate::import::ImportReport>),
    InterceptRules(Box<crate::intercept_rules::InterceptRulesView>),
    Module(Box<crate::modules::ModuleInfo>),
    Extension(Box<crate::extensions::ExtensionView>),
    ExtensionCommand(Box<crate::extensions::CommandRun>),
    /// A replay session was created or edited; `notes` is non-empty only when
    /// it was built from a pasted command.
    ReplaySaved {
        session: Box<ReplaySession>,
        notes: Vec<String>,
    },
    ReplayDefaults(Box<ReplaySettings>),
    Session(Box<SessionProfile>),
    MacroRun(Box<MacroRun>),
    CheckRun(Box<CheckRun>),
    /// An access-control comparison report.
    Access(Box<crate::access::AccessReport>),
    /// A Comparer report.
    Compare(Box<crate::compare::CompareReport>),
    /// A horizontal IDOR report.
    Horizontal(Box<crate::access::HorizontalReport>),
    /// A vertical privilege report.
    Vertical(Box<crate::access::VerticalReport>),
    WsReplayed(Box<crate::ws::WsReplayResult>),
    /// Jobs removed with [`Action::JobsDelete`].
    JobsDeleted(Box<oxytalon_store::JobsDeleted>),
    OrganizerDeleted {
        item: Option<i64>,
        collection: Option<String>,
    },
    Note(Box<oxytalon_store::notes::Note>),
    NoteDeleted(Box<oxytalon_store::notes::NoteSummary>),
    Workflow(Box<oxytalon_store::StoredWorkflow>),
    WorkflowDeleted(Box<oxytalon_store::StoredWorkflow>),
    ApiDeleted(Box<oxytalon_store::ApiSummary>),
    ApiInferred(serde_json::Value),
    ApiAuthzPolicy(serde_json::Value),
    WorkflowRan(Box<crate::workflows::WorkflowRun>),
}

/// What [`Engine::perform`] did.
#[derive(Debug, Clone)]
pub enum Performed {
    Done(Outcome),
    /// Held for a person; the action runs when approved.
    Pending(Approval),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Pending,
    /// Approved and run (see `outcome`), or running.
    Approved,
    Rejected,
}

impl ApprovalState {
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalState::Pending => "pending",
            ApprovalState::Approved => "approved",
            ApprovalState::Rejected => "rejected",
        }
    }
}

/// How an approved action ended.
#[derive(Debug, Clone, Serialize)]
pub struct ApprovalOutcome {
    pub ok: bool,
    /// The error code when it failed (`out_of_scope`, `not_found`...).
    pub code: Option<String>,
    pub message: String,
    /// The flow a send produced (also when scope refused it).
    pub flow_id: Option<i64>,
    /// The action's result as JSON (see [`Outcome`]).
    pub result: serde_json::Value,
}

/// An agent action waiting for (or decided by) a person.
#[derive(Debug, Clone, Serialize)]
pub struct Approval {
    pub id: u64,
    /// `agent:NAME`.
    pub actor: String,
    /// `replay.send`, `intercept.forward`, `match_replace.add`...
    pub action: String,
    pub class: ActionClass,
    /// One line for lists.
    pub summary: String,
    /// The action's arguments (bytes are in `request`).
    pub args: serde_json::Value,
    /// For sends: `scheme://host:port` (and HTTP version).
    pub target: Option<String>,
    /// The exact bytes that would be sent or forwarded, when there are any.
    #[serde(skip)]
    pub request: Option<Vec<u8>>,
    pub request_len: u64,
    /// Requests the action would send (a job's planned requests; 1 for a
    /// replay send, 0 for changes), session macro requests included (at
    /// most: an on-match macro and its retry are counted for every
    /// request). The budget counts them all.
    pub cost: u64,
    /// Further requests the action sends: a session profile's macro steps
    /// (or the steps of a macro being added), in order.
    pub extra_requests: Vec<ApprovalRequest>,
    pub state: ApprovalState,
    pub created_ms: i64,
    pub decided_ms: Option<i64>,
    pub decided_by: Option<String>,
    /// The rejection reason, shown to the agent.
    pub reason: Option<String>,
    pub outcome: Option<ApprovalOutcome>,
    /// Set on a pending send whose `cost` does not fit the agent's hourly
    /// budget right now (other sends used it while this one waited):
    /// approving it now is refused and leaves it pending. Filled when the
    /// approval is read, so it is always current.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_warning: Option<String>,
    /// Set on a background workflow run a trigger held: its cost is
    /// governed by the workflow's daily cap, not the agent budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    /// What approving it lets the session profiles in it send, and where.
    #[serde(skip)]
    pub(crate) profile_uses: Vec<crate::profile_sends::ProfileUse>,
    /// What it replaces, and the counter of changes when the agent asked.
    #[serde(skip)]
    pub(crate) replaces: Option<(String, u64)>,
}

impl Approval {
    /// Say what it lets session profiles send, and remember it for the
    /// decision.
    fn lets_go(&mut self, uses: Vec<crate::profile_sends::ProfileUse>) {
        for u in &uses {
            self.summary.push_str(&format!("; {}", u.describe()));
        }
        self.profile_uses = uses;
    }
}

/// A further request an approval shows (a macro step).
#[derive(Debug, Clone, Serialize)]
pub struct ApprovalRequest {
    /// `macro login (before) step 1`.
    pub label: String,
    /// `scheme://host:port HTTP/x`.
    pub target: String,
    #[serde(skip)]
    pub request: Vec<u8>,
    pub request_len: u64,
}

struct Entry {
    approval: Approval,
    /// Taken when the action runs.
    action: Option<Action>,
}

/// In-memory agent state: the policy (also persisted), the queue and the
/// budget ledger. Approvals are not persisted: a stopping daemon rejects
/// whatever is pending (audited).
#[derive(Default)]
pub(crate) struct AgentState {
    policy: AgentPolicy,
    next_id: u64,
    queue: BTreeMap<u64, Entry>,
    /// Send times (Unix ms) per actor, the last hour.
    ledger: HashMap<String, VecDeque<i64>>,
}

impl AgentState {
    pub(crate) fn new(policy: AgentPolicy) -> Self {
        Self {
            policy,
            next_id: 0,
            queue: BTreeMap::new(),
            ledger: HashMap::new(),
        }
    }

    fn used(&mut self, actor: &str, now: i64) -> u32 {
        let Some(times) = self.ledger.get_mut(actor) else {
            return 0;
        };
        while times.front().is_some_and(|t| *t <= now - HOUR_MS) {
            times.pop_front();
        }
        times.len() as u32
    }

    /// Why a pending send would be refused by the budget if approved now,
    /// or `None` when it fits (the kill switch is reported elsewhere).
    fn budget_warning(&mut self, approval: &Approval) -> Option<String> {
        if approval.state != ApprovalState::Pending
            || approval.class != ActionClass::Send
            || approval.trigger.is_some()
        {
            return None;
        }
        let used = self.used(&approval.actor, now_ms());
        let mut policy = self.policy.clone();
        policy.stopped = false;
        policy.mode = PolicyMode::Auto;
        match verdict_for(&policy, approval.class, used, approval.cost) {
            Verdict::Refuse(m) => Some(m),
            _ => None,
        }
    }

    /// Check the policy for an action that runs now, and take a budget slot
    /// for a send (so concurrent sends cannot overshoot).
    fn admit_run(&mut self, actor: &str, class: ActionClass, cost: u64) -> Result<(), Error> {
        let now = now_ms();
        let used = self.used(actor, now);
        let mut policy = self.policy.clone();
        // An approved action runs whatever the mode; budget and kill switch still apply.
        policy.mode = PolicyMode::Auto;
        match verdict_for(&policy, class, used, cost) {
            Verdict::Refuse(m) => Err(Error::permission_denied(m)),
            _ => {
                if class == ActionClass::Send {
                    let times = self.ledger.entry(actor.to_string()).or_default();
                    times.extend(std::iter::repeat_n(now, cost as usize));
                }
                Ok(())
            }
        }
    }

    fn trim_decided(&mut self) {
        let decided: Vec<u64> = self
            .queue
            .iter()
            .filter(|(_, e)| e.approval.state != ApprovalState::Pending)
            .map(|(id, _)| *id)
            .collect();
        if decided.len() > KEEP_DECIDED {
            for id in &decided[..decided.len() - KEEP_DECIDED] {
                self.queue.remove(id);
            }
        }
    }
}

/// Copy a send's session profile definition into its selection (so an
/// approved send runs the macros the person saw); returns it.
fn snapshot_session(
    engine: &Engine,
    sel: &mut Option<SessionSel>,
) -> Result<Option<ProfileConfig>, Error> {
    let Some(sel) = sel else {
        return Ok(None);
    };
    if let Some(c) = &sel.snapshot {
        return Ok(Some((**c).clone()));
    }
    let (_, c) = engine.session_config(&sel.profile)?;
    sel.snapshot = Some(Box::new(c.clone()));
    Ok(Some(c))
}

/// A race runs its profile's before macros once.
fn race_extra(c: &ProfileConfig) -> u64 {
    c.macros
        .iter()
        .filter(|m| m.trigger.is_before())
        .map(|m| m.steps.len() as u64)
        .sum()
}

/// Load the stored policy (the default when none is stored).
pub(crate) fn load_policy(store: &oxytalon_store::Store) -> Result<AgentPolicy, Error> {
    Ok(match store.setting(POLICY_KEY)? {
        Some(v) => serde_json::from_value(v)
            .map_err(|e| Error::internal(format!("stored agent policy is corrupt: {e}")))?,
        None => AgentPolicy::default(),
    })
}

/// The serde name of a unit enum value (`response`, `header_line`).
fn serde_name<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        _ => "?".into(),
    }
}

pub(crate) fn hex_sha256(b: &[u8]) -> String {
    let d = Sha256::digest(b);
    d.iter().map(|x| format!("{x:02x}")).collect()
}

fn clip(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// The first line of some bytes, for summaries.
/// "request", "response", or "WebSocket text message to_server".
fn held_kind(item: &HeldItem) -> String {
    if item.websocket {
        format!("WebSocket {} message {}", item.method, item.direction)
    } else {
        item.direction.clone()
    }
}

fn first_line(b: &[u8]) -> String {
    let line = b.split(|c| *c == b'\n').next().unwrap_or_default();
    clip(String::from_utf8_lossy(line).trim_end(), 200)
}

/// Words in an approval that a person would read as others: a host named
/// `sh\u{43e}p.test` looks like the one they know.
fn disguised(a: &Approval) -> Vec<String> {
    const MAX: usize = 3;
    let args = a.args.to_string();
    let request = a.request.as_deref().map(String::from_utf8_lossy);
    let texts = [Some(args.as_str()), a.target.as_deref(), request.as_deref()];
    let mut out: Vec<String> = Vec::new();
    for text in texts.into_iter().flatten() {
        for w in oxytalon_model::text::lookalikes(text, MAX) {
            let w = clip(&w, 80);
            if out.len() < MAX && !out.contains(&w) {
                out.push(w);
            }
        }
    }
    out
}

fn outcome_of(r: &Result<Outcome, Error>) -> ApprovalOutcome {
    match r {
        Ok(o) => ApprovalOutcome {
            ok: true,
            code: None,
            message: "ok".into(),
            flow_id: match o {
                Outcome::ReplaySent(s) => Some(s.flow.id),
                Outcome::WsReplayed(r) => Some(r.flow_id),
                _ => None,
            },
            result: serde_json::to_value(o).unwrap_or_default(),
        },
        Err(e) => ApprovalOutcome {
            ok: false,
            code: Some(e.code.as_str().to_string()),
            message: e.message.clone(),
            // A refused send is recorded as a flow; the message names it.
            flow_id: e
                .message
                .rsplit("recorded as flow ")
                .next()
                .filter(|_| e.message.contains("recorded as flow "))
                .and_then(|s| {
                    s.trim_end_matches(')')
                        .split(|c: char| !c.is_ascii_digit())
                        .next()
                })
                .and_then(|s| s.parse().ok()),
            result: serde_json::Value::Null,
        },
    }
}

impl Engine {
    fn agents(&self) -> std::sync::MutexGuard<'_, AgentState> {
        self.agents.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Refuse every call by an agent while the kill switch is on. Interfaces
    /// call this for each request, reads included.
    pub fn admit(&self, actor: &Origin) -> Result<(), Error> {
        if matches!(actor, Origin::Agent(_)) {
            let a = self.agents();
            if a.policy.stopped {
                return Err(Error::permission_denied(stopped_message(&a.policy)));
            }
        }
        Ok(())
    }

    pub fn agent_policy(&self) -> PolicyView {
        let mut a = self.agents();
        let now = now_ms();
        let actors: Vec<String> = a.ledger.keys().cloned().collect();
        let mut usage: Vec<(String, u32)> = actors
            .into_iter()
            .map(|k| {
                let n = a.used(&k, now);
                (k, n)
            })
            .filter(|(_, n)| *n > 0)
            .collect();
        usage.sort();
        PolicyView {
            policy: a.policy.clone(),
            usage,
        }
    }

    fn store_policy(
        &self,
        actor: &Origin,
        next: AgentPolicy,
        action: &str,
        args: serde_json::Value,
    ) -> Result<PolicyView, Error> {
        let value = serde_json::to_value(&next).map_err(|e| Error::internal(e.to_string()))?;
        self.store()
            .set_setting(actor, POLICY_KEY, &value, action, &args)?;
        self.agents().policy = next.clone();
        self.publish(
            actor,
            EventKind::AgentPolicyChanged {
                mode: next.mode.as_str().to_string(),
                max_requests_per_hour: next.max_requests_per_hour,
                stopped: next.stopped,
            },
        );
        Ok(self.agent_policy())
    }

    /// Change the mode and/or the budget. People only.
    pub fn set_agent_policy(
        &self,
        actor: &Origin,
        mode: Option<PolicyMode>,
        max_requests_per_hour: Option<u32>,
    ) -> Result<PolicyView, Error> {
        human_only(actor, "change the agent policy")?;
        let mut next = self.agents().policy.clone();
        if let Some(m) = mode {
            next.mode = m;
        }
        if let Some(n) = max_requests_per_hour {
            next.max_requests_per_hour = n;
        }
        let args = serde_json::json!({
            "mode": next.mode,
            "max_requests_per_hour": next.max_requests_per_hour,
        });
        self.store_policy(actor, next, "agent.policy.set", args)
    }

    /// Set the folder agents may import API descriptions from without
    /// asking; `None` closes it. People only.
    pub fn set_agent_import_dir(
        &self,
        actor: &Origin,
        dir: Option<&str>,
    ) -> Result<PolicyView, Error> {
        human_only(actor, "choose the folder agents import from")?;
        let dir = dir
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(crate::import::check_import_dir)
            .transpose()?;
        let mut next = self.agents().policy.clone();
        next.import_dir = dir;
        let args = serde_json::json!({ "import_dir": next.import_dir });
        self.store_policy(actor, next, "agent.policy.set", args)
    }

    /// Import an API description for `actor`. An agent's import that was
    /// read from files outside the policy's folder waits for a person.
    pub async fn import_api_from(
        self: &Arc<Self>,
        actor: &Origin,
        spec: crate::import::ImportSpec,
        files: Vec<String>,
    ) -> Result<Performed, Error> {
        let dir = self.agents().policy.import_dir.clone();
        let free = |f: &String| {
            dir.as_deref()
                .is_some_and(|d| crate::import::is_inside(d, f))
        };
        // The files of a person's agent may be on another computer than the
        // folder is.
        let allowed = match actor.person() {
            Some(_) => files.is_empty(),
            None => files.iter().all(free),
        };
        if !matches!(actor, Origin::Agent(_)) || allowed {
            let r = self.import_api(actor, spec).await?;
            return Ok(Performed::Done(Outcome::Imported(Box::new(r))));
        }
        self.require_module("import")?;
        let spec = Box::new(spec);
        self.perform(actor, Action::ApiImport { spec, files }).await
    }

    /// An agent that works for a person does nothing that the person may not
    /// do now, whatever they could do when it asked.
    fn within_person(&self, actor: &Origin, action: &Action) -> Result<(), Error> {
        let (Origin::Agent(_), Some(person)) = (actor, actor.person()) else {
            return Ok(());
        };
        let role = self.person_role(person)?;
        let needs = action.needs();
        if role < needs {
            return Err(Error::permission_denied(format!(
                "this agent works for {person}, a {role}: that needs the role {needs} in this \
                 project"
            )));
        }
        Ok(())
    }

    /// Why `actor` may not decide on `approval`, for clients to show before
    /// somebody tries. `None` for who may, and for callers this is no question
    /// for: agents, and a person who still has to give the passphrase.
    pub fn not_theirs(actor: &Origin, approval: &Approval) -> Option<String> {
        actor.role()?;
        Self::may_decide(actor, approval, "decide on actions")
            .err()
            .map(|e| e.message)
    }

    /// Whether `actor` may decide on `approval`: a lead on every one, a
    /// tester on those of their own agents.
    fn may_decide(actor: &Origin, approval: &Approval, what: &str) -> Result<(), Error> {
        person_only(actor, Role::Tester, what)?;
        let agent = crate::jobs::parse_actor(&approval.actor);
        if approval.trigger.is_none()
            && actor.person().is_some()
            && actor.person() == agent.person()
        {
            return Ok(());
        }
        human_only(actor, &format!("{what} that agents of others ask for"))
    }

    /// The list of people changed: what an agent asked for or runs that its
    /// person may not have it do any more, ends.
    pub(crate) fn end_agents_of_gone(&self, actor: &Origin) {
        let pending: Vec<u64> = {
            let state = self.agents();
            let over = |e: &&Entry| {
                let agent = crate::jobs::parse_actor(&e.approval.actor);
                e.approval.state == ApprovalState::Pending
                    && e.action
                        .as_ref()
                        .is_some_and(|a| self.within_person(&agent, a).is_err())
            };
            state
                .queue
                .values()
                .filter(over)
                .map(|e| e.approval.id)
                .collect()
        };
        let why = "the person this agent works for may not do this any more";
        for id in pending {
            let _ = self.reject(actor, id, why);
        }
        self.cancel_agent_jobs(why, |a| {
            a.person()
                .is_some_and(|p| self.person_role(p).map_or(true, |r| r < Role::Tester))
        });
    }

    /// The kill switch: refuse every agent call from now on and reject
    /// everything pending. People only, but never behind the passphrase: it
    /// must work at once. Persisted: a restarted daemon keeps agents stopped.
    pub fn stop_agents(&self, actor: &Origin, reason: &str) -> Result<PolicyView, Error> {
        let actor = &lock::plain(actor);
        if !lock::is_locked(actor) {
            person_only(actor, Role::Tester, "use the kill switch")?;
        }
        let mut next = self.agents().policy.clone();
        next.stopped = true;
        next.stopped_by = Some(actor.to_string());
        next.stopped_ms = Some(now_ms());
        next.stop_reason = Some(reason.trim().to_string()).filter(|r| !r.is_empty());
        let view = self.store_policy(
            actor,
            next,
            "agent.stop",
            serde_json::json!({ "reason": reason }),
        )?;
        let why = match reason.trim() {
            "" => "agents were stopped (kill switch)".to_string(),
            r => format!("agents were stopped (kill switch): {r}"),
        };
        self.reject_all_pending(actor, &why);
        self.cancel_agent_jobs(&why, |_| true);
        Ok(view)
    }

    pub fn resume_agents(&self, actor: &Origin) -> Result<PolicyView, Error> {
        human_only(actor, "resume agents")?;
        let mut next = self.agents().policy.clone();
        next.stopped = false;
        next.stopped_by = None;
        next.stopped_ms = None;
        next.stop_reason = None;
        self.store_policy(actor, next, "agent.resume", serde_json::json!({}))
    }

    /// Run a sending or state-changing action, or hold it for approval when
    /// an agent asks and the policy says so.
    pub async fn perform(
        self: &Arc<Self>,
        actor: &Origin,
        mut action: Action,
    ) -> Result<Performed, Error> {
        if let Some(m) = action.module() {
            self.require_module(m)?;
        }
        if let Origin::Member { role, .. } = actor
            && *role < Role::Tester
        {
            return Err(below(*role, Role::Tester, "send or change anything"));
        }
        let Origin::Agent(_) = actor else {
            return self.execute(actor, action).await.map(Performed::Done);
        };
        self.within_person(actor, &action)?;
        // An extension command's class is its manifest's risk; a read
        // command runs like any read-only call.
        if let Action::ExtensionCommand(spec) = &mut action {
            self.resolve_ext_command(spec)?;
            if spec.risk() == Some(oxytalon_ext::manifest::Risk::Read) {
                return self.execute(actor, action).await.map(Performed::Done);
            }
        }
        // Record every agent outcome on the live activity feed, whatever the
        // transport. A cooperating MCP client self-reports its calls, but an
        // agent speaking gRPC straight to the daemon does not, so the daemon
        // logs the state-changing action here itself.
        let kind = action.kind();
        let started = now_ms();
        let outcome = self.perform_governed(actor, action).await;
        let (result, error) = match &outcome {
            Ok(Performed::Done(_)) => ("ok".to_string(), String::new()),
            Ok(Performed::Pending(_)) => ("pending_approval".to_string(), String::new()),
            Err(e) => (e.code.as_str().to_string(), e.message.clone()),
        };
        let _ = self.agent_called(
            actor,
            crate::activity::AgentCall {
                tool: kind.to_string(),
                args: String::new(),
                result,
                error,
                duration_ms: (now_ms() - started).max(0) as u64,
            },
        );
        outcome
    }

    /// The governed body of [`perform`]: policy ask/auto, the send budget, the
    /// kill switch and the approval queue. [`perform`] wraps this to record the
    /// outcome on the live activity feed.
    async fn perform_governed(
        self: &Arc<Self>,
        actor: &Origin,
        mut action: Action,
    ) -> Result<Performed, Error> {
        lock::writer(actor)?;
        let who = actor.to_string();
        let class = action.class();
        // Resolve job sources now: the cost and the approval need them, and
        // an approved job must send what the person saw.
        // Session profiles are copied too: the macros the person sees are
        // the ones that run, and the budget counts their requests.
        // `hold` makes an action wait for a person even where the agent
        // policy would run it (what loses or hides something, a workflow's
        // `approval: always`).
        let mut hold = action.always_asks();
        let cost = match &mut action {
            Action::FuzzStart(spec) => {
                let (target, request) = self.resolve_job_source(&spec.source)?;
                spec.source = JobSource::Resolved { target, request };
                // The payloads the person sees are the ones that run.
                self.resolve_payload_sources(&mut spec.sets)?;
                // The payload workflow the person sees is the one that runs.
                if let Some(pw) = &mut spec.payload_workflow
                    && pw.definition.is_none()
                {
                    pw.definition = Some(Box::new(self.resolve_workflow(
                        &crate::workflows::WorkflowRunSpec {
                            workflow: Some(pw.name.clone()),
                            ..Default::default()
                        },
                    )?));
                }
                let planned = self.prepare_fuzz(spec)?.planned;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::FuzzContinue { id } => {
                let plan = self.plan_continue_fuzz(actor, *id)?;
                let extra = match &plan.spec.session {
                    Some(s) => self
                        .session_config(&s.profile)?
                        .1
                        .extra_requests(plan.remaining),
                    None => 0,
                };
                plan.remaining.saturating_add(extra)
            }
            Action::RaceStart(spec) => {
                let (target, request) = self.resolve_job_source(&spec.source)?;
                spec.source = JobSource::Resolved { target, request };
                if let Some(set) = &mut spec.payloads {
                    let mut sets = [std::mem::take(set)];
                    self.resolve_payload_sources(&mut sets)?;
                    let [resolved] = sets;
                    *set = resolved;
                }
                let n = self.prepare_race(spec)?.requests.len() as u64;
                let extra =
                    snapshot_session(self, &mut spec.session)?.map_or(0, |c| race_extra(&c));
                n.saturating_add(extra)
            }
            Action::ScriptAttackStart(spec) => {
                let (target, request) = self.resolve_job_source(&spec.source)?;
                spec.source = JobSource::Resolved { target, request };
                // The request cap is the worst case the script can send.
                let planned = self.prepare_script(spec)?.settings.max_requests;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::ActiveScanStart(spec) => {
                let planned = self.prepare_active(spec)?.estimated_requests;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::RetestStart(spec) => {
                let planned = self.retest_planned(spec)?;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::JsChunkFetch(spec) => {
                let planned = self.js_chunk_fetch_planned(spec)?;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::JsMapFetch(spec) => {
                let planned = self.js_map_fetch_planned(spec)?;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::OAuthRedirectStart(spec) => {
                let planned = self.oauth_redirect_planned(spec)?;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::ApiUndocumentedStart(spec) => {
                let planned = self.api_undocumented_planned(spec)?;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::GraphqlScanStart(spec) => {
                let planned = self.graphql_scan_planned(spec)?;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::GrpcReflectStart(spec) => {
                let planned = self.grpc_reflect_planned(spec)?;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::PlaybookStart(spec) => {
                // Fix the step list the person approves, and snapshot the
                // session so the macros they see are the ones that run.
                let planned = self.playbook_planned(spec)?;
                let session = snapshot_session(self, &mut spec.session)?;
                spec.resolved = Some(Box::new(crate::playbook::ResolvedPlaybook {
                    steps: spec.steps.clone(),
                    session: spec.session.clone(),
                }));
                let extra = session.map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::ApiAuthzStart(spec) => self.api_authz_planned(spec)?,
            Action::VulnConfirmStart(req) => self.confirm_planned(req)?,
            Action::VersionProbeStart(req) => self.version_probe_planned(req)?,
            Action::SmuggleScanStart(spec) => self.smuggle_planned(spec)?,
            Action::UploadScanStart(spec) => {
                let planned = self.upload_planned(spec)?;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::CrawlStart(spec) => {
                let planned = spec.max_pages.min(crate::crawl::MAX_PAGES) as u64;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::BrowserCrawlStart(spec) => {
                let planned = spec.max_requests();
                let extra =
                    snapshot_session(self, &mut spec.session)?.map_or(0, |c| c.extra_requests(1));
                planned.saturating_add(extra)
            }
            // DOM scans send no requests of their own (the browser does);
            // the budget is the request cap the gate enforces, plus the
            // session profile's macros if one logs the browser in.
            Action::DomScanStart(spec) => {
                let planned = spec.max_requests();
                let extra =
                    snapshot_session(self, &mut spec.session)?.map_or(0, |c| c.extra_requests(1));
                planned.saturating_add(extra)
            }
            Action::DiscoverStart(spec) => {
                let planned = spec.planned_requests() as u64;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::MineStart(spec) => {
                let planned = self.mine_planned(spec)?;
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::SequencerCapture(spec) => {
                let (target, request) = self.resolve_job_source(&spec.source)?;
                spec.source = JobSource::Resolved { target, request };
                let planned = u64::from(spec.samples);
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::CompareIdentities(spec) => {
                let (target, request) = self.resolve_job_source(&spec.source)?;
                spec.source = JobSource::Resolved { target, request };
                spec.validate()?;
                spec.requests()
            }
            Action::AccessScan(spec) => {
                // One baseline send plus one per test profile, for each flow.
                let per_flow = spec.profiles.len() as u64 + 1;
                (spec.flows.len() as u64).saturating_mul(per_flow)
            }
            Action::HorizontalScan(spec) => {
                // One baseline plus one replay per candidate id in each slot,
                // counted exactly as the scan picks them, times each swap
                // profile's before-macro steps (re-run on every send, since the
                // scan opens the session afresh each time).
                let mut total = 1u64;
                for (profile, cands) in self.horizontal_candidates(spec)? {
                    let macro_extra = if profile == crate::access::UNAUTHENTICATED {
                        0
                    } else {
                        self.session_config(&profile)
                            .map(|(_, c)| race_extra(&c))
                            .unwrap_or(0)
                    };
                    total = total.saturating_add(cands.saturating_mul(1 + macro_extra));
                }
                total
            }
            Action::VerticalScan(spec) => {
                // One baseline, the route as each identity, and the verb swaps.
                let methods = if spec.methods.is_empty() {
                    4
                } else {
                    spec.methods.len().saturating_sub(1) as u64
                };
                1 + spec.profiles.len() as u64 * (1 + methods.max(1))
            }
            Action::WsReplay(spec) => {
                let (_, handshake) = self.ws_replay_source(spec)?;
                spec.handshake = Some(handshake);
                let extra =
                    snapshot_session(self, &mut spec.session)?.map_or(0, |c| c.extra_requests(1));
                1 + extra
            }
            Action::TemplateScanStart(spec) => {
                crate::templates::agent_dirs(actor, &spec.dirs)?;
                let plan = self.plan_template_scan(spec).await?;
                let planned = plan.cost();
                spec.resolved = Some(plan);
                let extra = snapshot_session(self, &mut spec.session)?
                    .map_or(0, |c| c.extra_requests(planned));
                planned.saturating_add(extra)
            }
            Action::ScopeCheck { host, port, .. } => {
                hold = self.name_standing(host, *port)? == Standing::New;
                0
            }
            Action::FindingAdd(r) => {
                self.check_new_finding(actor, r)?;
                0
            }
            Action::FindingEdit(e) => {
                self.check_finding_edit(actor, e)?;
                0
            }
            Action::ApiImport { .. } => {
                hold = true;
                0
            }
            Action::TemplateDirsSet { dirs } => {
                // Refuse a list that would fail before a person sees it.
                crate::templates::check_dirs_exist(dirs)?;
                0
            }
            Action::ReplaySend { session, opts, .. } => {
                let extra =
                    snapshot_session(self, &mut opts.session)?.map_or(0, |c| c.extra_requests(1));
                // Following redirects may send up to MAX_REDIRECTS more requests.
                let follows = match &opts.settings {
                    Some(s) => s.follow_redirects,
                    None => {
                        let s = self.store().replay_session(&SessionRef::parse(session)?)?;
                        self.replay_settings(&s)?.follow_redirects
                    }
                };
                let hops = if follows == oxytalon_model::FollowRedirects::Never {
                    0
                } else {
                    oxytalon_model::MAX_REDIRECTS as u64
                };
                1 + extra + hops
            }
            Action::SessionMacroRun {
                profile,
                macro_name,
                snapshot,
            } => {
                let (_, c) = self.session_config(profile)?;
                let steps = c
                    .macros
                    .iter()
                    .find(|m| &m.name == macro_name)
                    .map(|m| m.steps.len() as u64)
                    .ok_or_else(|| {
                        Error::new(
                            ErrorCode::NotFound,
                            format!("session profile {profile:?} has no macro {macro_name:?}"),
                        )
                    })?;
                *snapshot = Some(Box::new(c));
                steps
            }
            Action::SessionCheckRun {
                profile,
                relogin,
                snapshot,
            } => {
                let (_, c) = self.session_config(profile)?;
                let check = c.check.as_ref().ok_or_else(|| {
                    Error::new(
                        ErrorCode::NotFound,
                        format!("session profile {profile:?} has no session check"),
                    )
                })?;
                // The check, and with `relogin` the macro and the check again.
                let cost = if *relogin {
                    2 + c.macro_steps(&check.login)
                } else {
                    1
                };
                *snapshot = Some(Box::new(c));
                cost
            }
            Action::SessionChange { change, .. } => {
                if change.person_only() {
                    human_only(actor, "set a session profile's credential or secrets")?;
                }
                self.resolve_session_change(change)?;
                0
            }
            Action::WorkflowRun(spec) => {
                self.resolve_workflow_target(spec)?;
                let def = self.resolve_workflow(spec)?;
                let compiled = def.compile()?;
                // Refused before anything is held: an agent never runs
                // shell commands, approved or not.
                self.workflow_shell_gate(actor, &def, "run")?;
                // `approval: always` holds every agent run; a definition
                // the agent wrote itself (not saved by a person) whose
                // policy widens methods or tools is held too.
                hold |= compiled.policy.approval == oxytalon_workflow::Approval::Always
                    || (spec.workflow.is_none() && !compiled.policy.widens().is_empty());
                let cost = u64::from(compiled.request_budget());
                spec.resolved = Some(Box::new(def));
                cost
            }
            Action::WorkflowSave(def) => {
                let compiled = def.compile()?;
                self.workflow_shell_gate(actor, def, "save")?;
                let widens = compiled.policy.widens();
                if !widens.is_empty() {
                    person_only(
                        actor,
                        Role::Tester,
                        &format!("save a workflow whose policy allows {}", widens.join(", ")),
                    )?;
                }
                0
            }
            Action::ExtensionCommand(spec) => {
                spec.resolved.as_ref().map_or(0, |r| u64::from(r.max_sends))
            }
            _ if class == ActionClass::Send => 1,
            _ => 0,
        };
        let mut verdict = {
            let mut a = self.agents();
            let used = a.used(&who, now_ms());
            match verdict_for(&a.policy, class, used, cost) {
                Verdict::Run if hold => Verdict::Ask,
                v => v,
            }
        };
        // Names the project has not seen: a person decides, also where the
        // policy would send at once. One that no rule allows is refused here,
        // because even the refusal after a lookup would have sent it out.
        let mut new_names = Vec::new();
        let mut foreign = None;
        let mut uses = Vec::new();
        if class == ActionClass::Send && !matches!(verdict, Verdict::Refuse(_)) {
            // Copy what a send would send now: an approval is for these
            // exact bytes.
            if let Action::ReplaySend {
                session, snapshot, ..
            } = &mut action
            {
                let r = SessionRef::parse(session)?;
                *snapshot = Some(Box::new(self.store().replay_session(&r)?));
            }
            // What these contact is chosen as they run; each send checks it.
            let while_running =
                matches!(action, Action::WorkflowRun(_) | Action::ExtensionCommand(_));
            let described = self.describe(actor, &action)?;
            for (host, port) in hosts_of(&described) {
                match self.name_standing(&host, port)? {
                    Standing::Known | Standing::Covered => {}
                    Standing::New => new_names.push(host),
                    Standing::Refused(_) if while_running => {}
                    Standing::Refused(_) => self.may_look_up(actor, &host, port)?,
                }
            }
            foreign = self.foreign_tokens(&action, &described)?;
            uses = self.profile_uses(&action, &described)?;
        } else if matches!(
            action,
            Action::InterceptForward { raw: Some(_), .. }
                | Action::RuleAdd(_)
                | Action::RuleUpdate { .. }
                | Action::WsRuleAdd(_)
                | Action::WsRuleUpdate { .. }
        ) {
            // Changes that put bytes of the agent's into traffic.
            foreign = self.foreign_tokens(&action, &self.describe(actor, &action)?)?;
        }
        if !new_names.is_empty()
            || !uses.is_empty()
            || (foreign.is_some() && !matches!(verdict, Verdict::Refuse(_)))
        {
            verdict = Verdict::Ask;
        }
        match verdict {
            Verdict::Refuse(m) => {
                let _ = self.store().append_audit(
                    actor,
                    "agent.refused",
                    &serde_json::json!({ "action": action.kind(), "reason": m }),
                    "permission_denied",
                );
                Err(Error::permission_denied(m))
            }
            Verdict::Run => {
                if let Action::ReplaySend { snapshot, .. } = &mut action {
                    *snapshot = None;
                }
                self.agents().admit_run(&who, class, cost)?;
                self.execute(actor, action).await.map(Performed::Done)
            }
            Verdict::Ask => {
                let mut approval = self.describe(actor, &action)?;
                approval.cost = cost;
                if !new_names.is_empty() {
                    approval.summary.push_str(&format!(
                        "; looks up {}, new to this project",
                        new_names.join(", ")
                    ));
                }
                if let Some(why) = foreign {
                    approval.summary.push_str(&format!("; {why}"));
                }
                approval.lets_go(uses);
                let approval = self.enqueue(approval, action)?;
                Ok(Performed::Pending(approval))
            }
        }
    }

    /// Build the approval record for an action (state pending, no id yet).
    fn describe(&self, actor: &Origin, action: &Action) -> Result<Approval, Error> {
        let mut target = None;
        let mut request = None;
        let mut extra_requests = Vec::new();
        let session = match action {
            Action::ReplaySend { opts, .. } => opts.session.as_ref(),
            Action::FuzzStart(spec) => spec.session.as_ref(),
            Action::RaceStart(spec) => spec.session.as_ref(),
            Action::ScriptAttackStart(spec) => spec.session.as_ref(),
            Action::ActiveScanStart(spec) => spec.session.as_ref(),
            Action::OAuthRedirectStart(spec) => spec.session.as_ref(),
            Action::ApiUndocumentedStart(spec) => spec.session.as_ref(),
            Action::GraphqlScanStart(spec) => spec.session.as_ref(),
            Action::GrpcReflectStart(spec) => spec.session.as_ref(),
            Action::JsMapFetch(spec) => spec.session.as_ref(),
            Action::JsChunkFetch(spec) => spec.session.as_ref(),
            Action::RetestStart(spec) => spec.session.as_ref(),
            Action::CrawlStart(spec) => spec.session.as_ref(),
            Action::BrowserCrawlStart(spec) => spec.session.as_ref(),
            Action::DomScanStart(spec) => spec.session.as_ref(),
            Action::UploadScanStart(spec) => spec.session.as_ref(),
            Action::DiscoverStart(spec) => spec.session.as_ref(),
            Action::MineStart(spec) => spec.session.as_ref(),
            Action::SequencerCapture(spec) => spec.session.as_ref(),
            Action::WsReplay(spec) => spec.session.as_ref(),
            Action::PlaybookStart(spec) => spec.session.as_ref(),
            Action::TemplateScanStart(spec) => spec.session.as_ref(),
            _ => None,
        };
        let session_info =
            session.and_then(|sel| sel.snapshot.as_ref().map(|c| describe_use(&sel.profile, c)));
        let (mut summary, mut args) = match action {
            Action::ReplaySend { opts, snapshot, .. } => {
                let s = snapshot.as_ref().expect("snapshot taken before describing");
                let t = &s.target;
                let url = format!("{}://{}:{}", t.scheme.as_str(), t.host, t.port);
                target = Some(format!("{url} {}", t.http_version.as_str()));
                request = Some(s.request.clone());
                let settings = match &opts.settings {
                    Some(o) => o.clone(),
                    None => self.replay_settings(s)?,
                };
                let follows = settings.follow_redirects != oxytalon_model::FollowRedirects::Never;
                (
                    format!(
                        "send replay {:?} to {url}: {}{}",
                        s.name,
                        first_line(&s.request),
                        if follows {
                            format!(
                                " (following {} redirects, up to {})",
                                settings.follow_redirects.as_str().replace('_', "-"),
                                oxytalon_model::MAX_REDIRECTS
                            )
                        } else {
                            String::new()
                        }
                    ),
                    serde_json::json!({
                        "session_id": s.id,
                        "session": s.name,
                        "sni": t.sni,
                        "update_content_length": opts.update_content_length,
                        "timeout_ms": opts.timeout.map(|d| d.as_millis() as u64),
                        "settings": settings,
                    }),
                )
            }
            Action::ReplayDelete { session } => (
                format!("delete replay session {session:?}"),
                serde_json::json!({ "session": session }),
            ),
            Action::ReplayReopen { session } => (
                match session.as_str() {
                    "" => "open the replay session closed last again".to_string(),
                    s => format!("open closed replay session {s:?} again"),
                },
                serde_json::json!({ "session": session }),
            ),
            Action::ReplayCreate {
                name,
                source,
                collection,
            } => {
                let from = match source {
                    ReplayCreateSource::Build(ReplaySource::Raw { request: r, .. }) => {
                        request = Some(r.clone());
                        "raw request".to_string()
                    }
                    ReplayCreateSource::Build(ReplaySource::Flow(id)) => format!("flow {id}"),
                    ReplayCreateSource::Text(_) => "pasted request".to_string(),
                };
                (
                    format!(
                        "create replay session {} from {from}",
                        name.as_deref().unwrap_or("(unnamed)"),
                    ),
                    serde_json::json!({
                        "name": name,
                        "from": from,
                        "collection": collection,
                    }),
                )
            }
            Action::ReplayUpdate { session, edit } => {
                if let Some(r) = &edit.request {
                    request = Some(r.clone());
                }
                let mut changed = Vec::new();
                if edit.name.is_some() {
                    changed.push("name");
                }
                if edit.request.is_some() {
                    changed.push("request");
                }
                if edit.url.is_some() {
                    changed.push("url");
                }
                if edit.sni.is_some() {
                    changed.push("sni");
                }
                if edit.http_version.is_some() {
                    changed.push("http version");
                }
                if edit.settings.is_some() {
                    changed.push("settings");
                }
                if edit.collection.is_some() {
                    changed.push("collection");
                }
                if edit.note.is_some() {
                    changed.push("note");
                }
                (
                    format!("edit replay session {session:?} ({})", changed.join(", ")),
                    serde_json::json!({ "session": session, "changed": changed }),
                )
            }
            Action::ReplayDefaultsSet(settings) => (
                format!(
                    "set project replay defaults (follow redirects: {})",
                    settings.follow_redirects.as_str(),
                ),
                serde_json::json!({ "settings": settings }),
            ),
            Action::InterceptSet(s) => (
                format!(
                    "turn {} {}{}",
                    match crate::proxy::own_person(actor) {
                        Some(p) => format!("the Intercept of {p}"),
                        None => "intercept".into(),
                    },
                    if s.enabled { "on" } else { "off" },
                    s.filter
                        .as_deref()
                        .map(|f| format!(" for {f}"))
                        .unwrap_or_default()
                ),
                serde_json::json!({ "settings": s }),
            ),
            Action::InterceptForward {
                id,
                raw,
                update_content_length,
                decoded,
                hold_response,
            } => {
                if *hold_response {
                    self.can_hold_response(*id)?;
                }
                if *decoded && raw.is_none() {
                    return Err(Error::invalid(
                        "forwarding decoded needs the edited message (head and decoded body)",
                    ));
                }
                let item = self.agents_item(actor, *id)?;
                target = Some(format!("{}://{}:{}", item.scheme, item.host, item.port));
                let bytes = raw.clone().unwrap_or_else(|| item.raw.clone());
                let what = match (raw.is_some(), decoded) {
                    (true, true) => "forward edited (decoded body, re-framed)",
                    (true, false) => "forward edited",
                    _ => "forward",
                };
                let s = format!(
                    "{what} held {} #{id} to {}{}: {}",
                    held_kind(&item),
                    item.host,
                    if *hold_response {
                        " and hold its response"
                    } else {
                        ""
                    },
                    first_line(&bytes)
                );
                request = Some(bytes);
                (
                    s,
                    serde_json::json!({
                        "item": id,
                        "direction": item.direction,
                        "websocket": item.websocket,
                        "edited": raw.is_some(),
                        "update_content_length": update_content_length,
                        "decoded": decoded,
                        "hold_response": hold_response,
                    }),
                )
            }
            Action::InterceptDrop { id } => {
                let item = self.agents_item(actor, *id)?;
                target = Some(format!("{}://{}:{}", item.scheme, item.host, item.port));
                let s = format!(
                    "drop held {} #{id} to {}: {}",
                    held_kind(&item),
                    item.host,
                    first_line(&item.raw)
                );
                request = Some(item.raw);
                (
                    s,
                    serde_json::json!({ "item": id, "websocket": item.websocket }),
                )
            }
            Action::RuleAdd(spec) => (
                format!(
                    "add match-and-replace rule {:?} ({} {}: {:?} -> {})",
                    spec.name,
                    serde_name(&spec.direction),
                    serde_name(&spec.part),
                    spec.pattern,
                    match &spec.transform {
                        Some(t) => t.describe(),
                        None => format!("{:?}", spec.replacement),
                    }
                ),
                serde_json::json!({ "spec": spec }),
            ),
            Action::RuleUpdate { id, spec } => (
                format!(
                    "{} match-and-replace rule {id} {:?}",
                    if spec.enabled {
                        "update (enabled)"
                    } else {
                        "update (disabled)"
                    },
                    spec.name
                ),
                serde_json::json!({ "id": id, "spec": spec }),
            ),
            Action::RuleMove { id, position } => (
                format!("move match-and-replace rule {id} to position {position}"),
                serde_json::json!({ "id": id, "position": position }),
            ),
            Action::RuleDelete { id } => (
                format!("delete match-and-replace rule {id}"),
                serde_json::json!({ "id": id }),
            ),
            Action::WsRuleAdd(spec) => (
                format!(
                    "add WebSocket match-and-replace rule {:?} ({}: {:?} -> {:?})",
                    spec.name,
                    spec.direction.as_str(),
                    spec.pattern,
                    spec.replacement
                ),
                serde_json::json!({ "spec": spec }),
            ),
            Action::WsRuleUpdate { id, spec } => (
                format!(
                    "{} WebSocket match-and-replace rule {id} {:?}",
                    if spec.enabled {
                        "update (enabled)"
                    } else {
                        "update (disabled)"
                    },
                    spec.name
                ),
                serde_json::json!({ "id": id, "spec": spec }),
            ),
            Action::WsRuleMove { id, position } => (
                format!("move WebSocket match-and-replace rule {id} to position {position}"),
                serde_json::json!({ "id": id, "position": position }),
            ),
            Action::WsRuleDelete { id } => (
                format!("delete WebSocket match-and-replace rule {id}"),
                serde_json::json!({ "id": id }),
            ),
            Action::FuzzStart(spec) => {
                let prep = self.prepare_fuzz(spec)?;
                target = Some(format!(
                    "{}://{}:{} {}",
                    prep.target.scheme.as_str(),
                    prep.target.host,
                    prep.target.port,
                    prep.target.http_version.as_str()
                ));
                request = Some(prep.marked());
                (prep.summary(spec), prep.config(spec))
            }
            Action::FuzzContinue { id } => {
                let plan = self.plan_continue_fuzz(actor, *id)?;
                target = Some(plan.job.target.clone());
                request = Some(plan.job.request.clone());
                (
                    format!(
                        "continue fuzz job {id} ({}): send the {} request(s) it has not tested, {} of them throttled or unreachable before; requests already tested are not sent again{}",
                        plan.job.state,
                        plan.remaining,
                        plan.retried,
                        plan.spec
                            .session
                            .as_ref()
                            .map(|s| format!("; session profile {}", s.profile))
                            .unwrap_or_default()
                    ),
                    serde_json::json!({
                        "job_id": id,
                        "remaining": plan.remaining,
                        "retried": plan.retried,
                        "total": plan.job.total,
                    }),
                )
            }
            Action::RaceStart(spec) => {
                let prep = self.prepare_race(spec)?;
                let t = &prep.target;
                target = Some(format!(
                    "{}://{}:{} {}",
                    t.scheme.as_str(),
                    t.host,
                    t.port,
                    t.http_version.as_str()
                ));
                let n = prep.requests.len();
                let s = format!(
                    "race {n} requests ({}) to {}: {}",
                    if t.http_version == oxytalon_model::HttpVersion::Http2 {
                        "HTTP/2 single packet"
                    } else {
                        "HTTP/1 last-byte sync"
                    },
                    target.as_deref().unwrap_or_default(),
                    first_line(&prep.request)
                );
                request = Some(prep.request);
                (
                    s,
                    serde_json::json!({
                        "requests": n,
                        "variants": spec.payloads.as_ref().map(|p| p.len()),
                        "timeout_ms": spec.timeout_ms,
                        "update_content_length": spec.update_content_length,
                    }),
                )
            }
            Action::ScriptAttackStart(spec) => {
                let prep = self.prepare_script(spec)?;
                target = Some(format!(
                    "{}://{}:{} {}",
                    prep.target.scheme.as_str(),
                    prep.target.host,
                    prep.target.port,
                    prep.target.http_version.as_str()
                ));
                request = Some(prep.request.clone());
                let s = format!(
                    "scripted attack on {}://{}:{}: up to {} request(s), {} at a time{}{}",
                    prep.target.scheme.as_str(),
                    prep.target.host,
                    prep.target.port,
                    prep.settings.max_requests,
                    prep.settings.concurrency,
                    if prep.settings.rate > 0.0 {
                        format!(", {:.0}/s", prep.settings.rate)
                    } else {
                        String::new()
                    },
                    prep.settings
                        .pool
                        .as_ref()
                        .map(|p| format!(", pool {p}"))
                        .unwrap_or_default()
                );
                (
                    s,
                    serde_json::json!({
                        "concurrency": prep.settings.concurrency,
                        "rate": prep.settings.rate,
                        "max_requests": prep.settings.max_requests,
                        "queued_total": prep.queued_total,
                        "has_handler": prep.has_handler,
                        "pool": prep.settings.pool,
                        "script_len": spec.code.len(),
                    }),
                )
            }
            Action::ActiveScanStart(spec) => {
                let prep = self.prepare_active(spec)?;
                target = Some(match prep.targets.first() {
                    Some(t) => format!(
                        "{}://{}:{} {} (+{} more)",
                        t.target.scheme.as_str(),
                        t.target.host,
                        t.target.port,
                        t.target.http_version.as_str(),
                        prep.targets.len().saturating_sub(1)
                    ),
                    None => "no targets".into(),
                });
                request = prep.targets.first().map(|t| t.request.clone());
                let mut args = prep.plan();
                args["record_all"] = serde_json::json!(spec.record_all);
                (prep.summary(), args)
            }
            Action::CrawlStart(spec) => {
                let preview = self.preview_crawl(actor, spec)?;
                target = Some(spec.seeds.first().cloned().unwrap_or_default());
                (
                    preview.message.unwrap_or_else(|| "crawl".into()),
                    preview.config,
                )
            }
            Action::BrowserCrawlStart(spec) => {
                let preview = self.preview_browser_crawl(actor, spec)?;
                target = Some(spec.seeds.first().cloned().unwrap_or_default());
                (
                    preview.message.unwrap_or_else(|| "browser crawl".into()),
                    preview.config,
                )
            }
            Action::DomScanStart(spec) => {
                let preview = self.preview_dom_scan(actor, spec)?;
                target = Some(spec.urls.first().cloned().unwrap_or_default());
                (
                    preview.message.unwrap_or_else(|| "DOM scan".into()),
                    preview.config,
                )
            }
            Action::DiscoverStart(spec) => {
                let preview = self.preview_discovery(actor, spec)?;
                target = Some(spec.urls.first().cloned().unwrap_or_default());
                (
                    preview.message.unwrap_or_else(|| "discover".into()),
                    preview.config,
                )
            }
            Action::MineStart(spec) => {
                let preview = self.preview_mine(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview.message.unwrap_or_else(|| "param mine".into()),
                    preview.config,
                )
            }
            Action::PlaybookStart(spec) => {
                let preview = self.preview_playbook(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview.message.unwrap_or_else(|| "playbook".into()),
                    preview.config,
                )
            }
            Action::RetestStart(spec) => {
                let preview = self.preview_retest(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview.message.unwrap_or_else(|| "retest findings".into()),
                    preview.config,
                )
            }
            Action::JsChunkFetch(spec) => {
                let preview = self.preview_js_chunk_fetch(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "fetch script chunks".into()),
                    preview.config,
                )
            }
            Action::JsMapFetch(spec) => {
                let preview = self.preview_js_map_fetch(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "fetch source maps".into()),
                    preview.config,
                )
            }
            Action::GraphqlScanStart(spec) => {
                let preview = self.preview_graphql_scan(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview.message.unwrap_or_else(|| "GraphQL checks".into()),
                    preview.config,
                )
            }
            Action::GrpcReflectStart(spec) => {
                let preview = self.preview_grpc_reflect(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "gRPC server reflection".into()),
                    preview.config,
                )
            }
            Action::ApiUndocumentedStart(spec) => {
                let preview = self.preview_api_undocumented(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "probe for undocumented endpoints".into()),
                    preview.config,
                )
            }
            Action::ApiAuthzStart(spec) => {
                let preview = self.preview_api_authz(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "authorization matrix".into()),
                    preview.config,
                )
            }
            Action::VulnConfirmStart(req) => {
                let preview = self.preview_confirm(actor, req)?;
                target = Some(preview.target.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "confirm CVEs with their checks".into()),
                    preview.config,
                )
            }
            Action::VersionProbeStart(req) => {
                let preview = self.preview_version_probe(actor, req)?;
                target = Some(preview.target.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "probe version files".into()),
                    preview.config,
                )
            }
            Action::ApiAuthzPolicySet { api, policy } => match policy {
                Some(p) => (
                    format!(
                        "set the authorization policy of API {api}: {} identities, {} rules, {} marks",
                        p.identities.len(),
                        p.rules.len(),
                        p.marks.len()
                    ),
                    serde_json::json!({
                        "api": api,
                        "identities": p.identities.len(),
                        "rules": p.rules.len(),
                        "marks": p.marks.len(),
                    }),
                ),
                None => (
                    format!("clear the authorization policy of API {api}"),
                    serde_json::json!({ "api": api, "cleared": true }),
                ),
            },
            Action::OAuthRedirectStart(spec) => {
                let preview = self.preview_oauth_redirect(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "oauth redirect_uri scan".into()),
                    preview.config,
                )
            }
            Action::SmuggleScanStart(spec) => {
                let preview = self.preview_smuggle(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "request-smuggling scan".into()),
                    preview.config,
                )
            }
            Action::UploadScanStart(spec) => {
                let preview = self.preview_upload_scan(actor, spec)?;
                target = Some(preview.target.clone());
                (
                    preview.message.unwrap_or_else(|| "file-upload scan".into()),
                    preview.config,
                )
            }
            Action::SequencerCapture(spec) => {
                let preview = self.preview_capture(actor, spec)?;
                target = Some(preview.target.clone());
                request = Some(preview.request.clone());
                (
                    preview
                        .message
                        .unwrap_or_else(|| "sequencer capture".into()),
                    preview.config,
                )
            }
            Action::HorizontalScan(spec) => {
                if let Ok((t, req, _, _)) =
                    self.replay_source(crate::replay::ReplaySource::Flow(spec.flow_id))
                {
                    target = Some(format!(
                        "{}://{}:{} {}",
                        t.scheme.as_str(),
                        t.host,
                        t.port,
                        t.http_version.as_str()
                    ));
                    request = Some(req);
                }
                (
                    format!(
                        "horizontal IDOR check: flow {} replayed as {} other identit(y/ies) with their own ids",
                        spec.flow_id,
                        spec.swaps.len()
                    ),
                    serde_json::json!({
                        "flow": spec.flow_id,
                        "swaps": spec.swaps,
                        "similarity": spec.similarity,
                    }),
                )
            }
            Action::VerticalScan(spec) => {
                if let Ok((t, req, _, _)) =
                    self.replay_source(crate::replay::ReplaySource::Flow(spec.flow_id))
                {
                    target = Some(format!(
                        "{}://{}:{} {}",
                        t.scheme.as_str(),
                        t.host,
                        t.port,
                        t.http_version.as_str()
                    ));
                    request = Some(req);
                }
                (
                    format!(
                        "vertical privilege check: flow {} replayed as {} lower identit(y/ies), as-is and with other methods",
                        spec.flow_id,
                        spec.profiles.len()
                    ),
                    serde_json::json!({
                        "flow": spec.flow_id,
                        "profiles": spec.profiles,
                        "methods": spec.methods,
                        "similarity": spec.similarity,
                        "expect_denied": spec.expect_denied,
                    }),
                )
            }
            Action::WsReplay(spec) => {
                let (t, handshake) = self.ws_replay_source(spec)?;
                target = Some(format!("{} {}", t.url(), t.http_version.as_str()));
                request = Some(handshake.clone());
                let first = spec
                    .messages
                    .first()
                    .map(|m| format!(", first: {}", first_line(&m.payload)))
                    .unwrap_or_default();
                (
                    format!(
                        "open a WebSocket to {} ({}) and send {} message(s){first}",
                        t.url(),
                        first_line(&handshake),
                        spec.messages.len()
                    ),
                    serde_json::json!({
                        "source_flow": spec.flow_id,
                        "edited_handshake": spec.handshake.is_some(),
                        "messages": spec.messages.iter().map(|m| serde_json::json!({
                            "opcode": m.opcode.as_str(),
                            "len": m.payload.len(),
                            "preview": first_line(&m.payload),
                        })).collect::<Vec<_>>(),
                        "settle_ms": spec.settle.as_millis() as u64,
                        "timeout_ms": spec.timeout.as_millis() as u64,
                    }),
                )
            }
            Action::CompareIdentities(spec) => {
                if let Ok((t, req)) = self.resolve_job_source(&spec.source) {
                    target = Some(format!(
                        "{}://{}:{} {}",
                        t.scheme.as_str(),
                        t.host,
                        t.port,
                        t.http_version.as_str()
                    ));
                    request = Some(req);
                }
                (
                    format!(
                        "compare responses: send this request as {} and as {} ({} time(s) each, {} request(s))",
                        spec.baseline
                            .as_deref()
                            .unwrap_or(crate::compare::AS_CAPTURED),
                        spec.identities.join(", "),
                        spec.repeat,
                        spec.requests()
                    ),
                    serde_json::json!({
                        "identities": spec.identities,
                        "baseline": spec.baseline,
                        "repeat": spec.repeat,
                        "options": spec.options,
                    }),
                )
            }
            Action::AccessScan(spec) => {
                if let Some(&first) = spec.flows.first()
                    && let Ok((t, req, _, _)) =
                        self.replay_source(crate::replay::ReplaySource::Flow(first))
                {
                    target = Some(format!(
                        "{}://{}:{} {}",
                        t.scheme.as_str(),
                        t.host,
                        t.port,
                        t.http_version.as_str()
                    ));
                    request = Some(req);
                }
                (
                    format!(
                        "access-control scan: replay {} flow(s) under {} test profile(s)",
                        spec.flows.len(),
                        spec.profiles.len()
                    ),
                    serde_json::json!({
                        "flows": spec.flows,
                        "profiles": spec.profiles,
                        "baseline_profile": spec.baseline_profile,
                        "similarity": spec.similarity,
                        "expect_denied": spec.expect_denied,
                    }),
                )
            }
            Action::TemplateScanStart(spec) => {
                let plan = spec
                    .resolved
                    .as_ref()
                    .expect("template scan planned before describing");
                let mut t = plan
                    .targets
                    .iter()
                    .take(20)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                if plan.targets.len() > 20 {
                    t.push_str(&format!(" and {} more", plan.targets.len() - 20));
                }
                target = Some(t);
                request = Some(
                    plan.templates
                        .iter()
                        .map(|t| format!("{} [{}] {}\n", t.id, t.severity.as_str(), t.name))
                        .collect::<String>()
                        .into_bytes(),
                );
                (plan.summary(), plan.config())
            }
            Action::ScopeCheck { host, port, path } => (
                format!(
                    "look up {host} and check whether port {port} is in scope; the name itself goes out in the DNS query"
                ),
                serde_json::json!({ "host": host, "port": port, "path": path }),
            ),
            Action::ApiImport { spec, files } => (
                format!(
                    "{} as an API description and read its contents: {}",
                    if spec.dry_run { "preview" } else { "import" },
                    files.join(", ")
                ),
                serde_json::json!({
                    "files": files,
                    "bytes": spec.data.len() + spec.env.len(),
                    "sha256": hex_sha256(&spec.data),
                    "name": spec.name,
                    "base_url": spec.base_url,
                    "include_unsafe": spec.include_unsafe,
                    "dry_run": spec.dry_run,
                }),
            ),
            Action::TemplateDirsSet { dirs } => {
                let old = self.template_settings().map(|s| s.dirs).unwrap_or_default();
                let list = |d: &[std::path::PathBuf]| {
                    if d.is_empty() {
                        "none".to_string()
                    } else {
                        d.iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                };
                (
                    format!(
                        "set the project's template directories to {} (was {}); template scans and listings read every YAML file under them on the daemon's machine",
                        list(dirs),
                        list(&old)
                    ),
                    serde_json::json!({ "dirs": dirs, "was": old }),
                )
            }
            Action::JobControl { id, op } => (
                format!("{} job {id}", op.as_str()),
                serde_json::json!({ "job_id": id, "op": op }),
            ),
            Action::JobsDelete { ids } => (
                match ids {
                    Some(ids) => format!(
                        "remove job{} {} and {} results",
                        if ids.len() == 1 { "" } else { "s" },
                        ids.iter()
                            .map(i64::to_string)
                            .collect::<Vec<_>>()
                            .join(", "),
                        if ids.len() == 1 { "its" } else { "their" },
                    ),
                    None => "remove every finished job and its results".to_string(),
                },
                serde_json::json!({ "job_ids": ids }),
            ),
            Action::OrganizerDelete { id } => {
                let i = self.organizer_item(*id)?.item;
                (
                    format!("delete organizer item {id} ({})", i.title),
                    serde_json::json!({ "id": id, "title": i.title, "kind": i.kind }),
                )
            }
            Action::OrganizerDeleteCollection { name } => {
                let c = self.organizer_collection(name)?;
                (
                    format!(
                        "delete organizer collection {} ({} items stay)",
                        c.name, c.items
                    ),
                    serde_json::json!({ "name": c.name, "items": c.items }),
                )
            }
            Action::NoteEdit { id, edit } => {
                let n = self.store().note(*id)?.summary;
                let mut what = Vec::new();
                if let Some(b) = &edit.body {
                    what.push(format!(
                        "replace its text ({} bytes now, {} after)",
                        n.body_len,
                        b.len()
                    ));
                }
                if let Some(t) = &edit.title {
                    what.push(format!("call it {t:?}"));
                }
                if let Some(f) = &edit.folder {
                    what.push(format!("file it under {f:?}"));
                }
                (
                    format!("change note {id} ({}): {}", n.title, what.join(", ")),
                    serde_json::json!({ "id": id, "note": n.title, "change": edit }),
                )
            }
            Action::NoteDelete { id } => {
                let n = self.store().note(*id)?.summary;
                (
                    format!("delete note {id} ({}, {} bytes)", n.title, n.body_len),
                    serde_json::json!({ "id": id, "title": n.title, "folder": n.folder }),
                )
            }
            Action::FindingSetStatus { id, status, note } => {
                let f = self.finding(*id)?.finding;
                (
                    format!(
                        "mark finding {id} ({}, {}) as {}{}",
                        f.title,
                        f.host,
                        status.as_str(),
                        note.as_deref()
                            .map(|n| format!(": {n}"))
                            .unwrap_or_default()
                    ),
                    serde_json::json!({ "id": id, "from": f.status, "to": status, "note": note }),
                )
            }
            Action::FindingAdd(r) => {
                let url = self.check_new_finding(actor, r)?;
                (
                    format!(
                        "record a {} finding on {url}: {}",
                        visible_line(&r.severity),
                        visible_line(&r.title)
                    ),
                    serde_json::json!(r),
                )
            }
            Action::FindingEdit(e) => {
                let f = self.check_finding_edit(actor, e)?;
                (
                    format!("change finding {} ({}, {})", f.id, f.title, f.host),
                    serde_json::json!(e),
                )
            }
            Action::ExtensionCommand(spec) => {
                let r = spec.resolved.as_ref().expect("resolved before describing");
                let mut params = spec.params.clone();
                if params.len() > 2000 {
                    let mut end = 2000;
                    while !params.is_char_boundary(end) {
                        end -= 1;
                    }
                    params.truncate(end);
                    params.push('…');
                }
                (
                    format!(
                        "run command {:?} of extension {:?} (risk {}{}) with params {params}",
                        spec.command,
                        spec.id,
                        r.risk.as_str(),
                        if r.max_sends > 0 {
                            format!(", up to {} request(s)", r.max_sends)
                        } else {
                            String::new()
                        }
                    ),
                    serde_json::json!({
                        "extension": spec.id,
                        "command": spec.command,
                        "risk": r.risk.as_str(),
                        "max_sends": r.max_sends,
                        "sha256": r.sha256,
                        "params": spec.params,
                    }),
                )
            }
            Action::ExtensionSet { id, enabled } => (
                format!(
                    "{} the {id} extension",
                    if *enabled { "load" } else { "unload" }
                ),
                serde_json::json!({ "extension": id, "enabled": enabled }),
            ),
            Action::ModuleSet { id, enabled } => (
                format!(
                    "{} the {id} module in this project",
                    if *enabled { "enable" } else { "disable" }
                ),
                serde_json::json!({ "module": id, "enabled": enabled }),
            ),
            Action::InterceptSkip(skip) => {
                self.intercept_rules()?.rules.without(skip)?;
                (
                    format!("stop intercept from holding {}", skip.describe()),
                    serde_json::json!({ "skip": skip }),
                )
            }
            Action::InterceptRelease { ids, drop } => {
                let items = ids
                    .iter()
                    .map(|id| self.agents_item(actor, *id))
                    .collect::<Result<Vec<_>, _>>()?;
                let lines: Vec<String> = items
                    .iter()
                    .map(|i| {
                        format!(
                            "#{} {} {}://{}:{} {}",
                            i.id,
                            held_kind(i),
                            i.scheme,
                            i.host,
                            i.port,
                            first_line(&i.raw)
                        )
                    })
                    .collect();
                (
                    format!(
                        "{} {} held message(s): {}",
                        if *drop { "drop" } else { "forward unchanged" },
                        items.len(),
                        lines.join("; ")
                    ),
                    serde_json::json!({ "items": ids, "messages": lines, "drop": drop }),
                )
            }
            Action::InterceptRulesSet(rules) => (
                format!(
                    "replace the interception rules (requests: {}; responses: {}; at start: {})",
                    describe_rows(&rules.request),
                    describe_rows(&rules.response),
                    rules.on_start.as_str()
                ),
                serde_json::json!({ "rules": rules }),
            ),
            Action::HighlightRulesSet(rules) => (
                format!(
                    "replace the Highlighter rules ({} rules: {})",
                    rules.len(),
                    rules
                        .iter()
                        .take(20)
                        .map(|r| format!(
                            "{}{} /{}/",
                            r.id,
                            if r.enabled { "" } else { " (off)" },
                            r.regex.chars().take(80).collect::<String>()
                        ))
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
                serde_json::json!({ "rules": rules }),
            ),
            Action::SuppressRulesSet(rules) => (
                format!(
                    "replace the findings' suppression rules and apply them to every stored finding ({} rules: {})",
                    rules.len(),
                    rules
                        .iter()
                        .take(20)
                        .map(|r| {
                            let mut parts = Vec::new();
                            for (k, v) in [
                                ("check", &r.check),
                                ("host", &r.host),
                                ("path", &r.path),
                                ("param", &r.param),
                                ("source", &r.source),
                                ("evidence", &r.evidence),
                            ] {
                                if let Some(v) = v {
                                    parts.push(format!(
                                        "{k}={}",
                                        v.chars().take(80).collect::<String>()
                                    ));
                                }
                            }
                            format!(
                                "{} {}{} [{}]",
                                r.id,
                                r.action.as_str(),
                                if r.enabled { "" } else { " (off)" },
                                parts.join(" ")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
                serde_json::json!({ "rules": rules }),
            ),
            Action::CheckSet { id, enabled } => (
                format!(
                    "{} passive check {id:?}",
                    if *enabled { "enable" } else { "disable" }
                ),
                serde_json::json!({ "check": id, "enabled": enabled }),
            ),
            Action::SessionChange { profile, change } => {
                let sources: Vec<(String, &JobSource)> = match change {
                    SessionChange::AddMacro { steps, .. } => steps
                        .iter()
                        .enumerate()
                        .map(|(i, s)| (format!("macro step {}", i + 1), s))
                        .collect(),
                    SessionChange::SetCheck(Some(c)) => vec![("session check".into(), &c.step)],
                    _ => Vec::new(),
                };
                {
                    for (label, s) in sources {
                        if let JobSource::Resolved {
                            target: t,
                            request: r,
                        } = s
                        {
                            extra_requests.push(ApprovalRequest {
                                label,
                                target: format!(
                                    "{}://{}:{} {}",
                                    t.scheme.as_str(),
                                    t.host,
                                    t.port,
                                    t.http_version.as_str()
                                ),
                                request_len: r.len() as u64,
                                request: r.clone(),
                            });
                        }
                    }
                }
                let args = match change {
                    SessionChange::AddRule(r) => serde_json::json!({ "rule": r }),
                    SessionChange::SetVariable { name, value } => {
                        serde_json::json!({ "variable": name, "set": value.is_some() })
                    }
                    SessionChange::SetTracking(h) => serde_json::json!({ "hosts": h }),
                    SessionChange::AddMacro {
                        name,
                        trigger,
                        extract,
                        ..
                    } => serde_json::json!({
                        "macro": name,
                        "trigger": trigger.text(),
                        "extract": extract.iter().map(|r| r.spec()).collect::<Vec<_>>(),
                    }),
                    SessionChange::RemoveRule(id) => serde_json::json!({ "rule_id": id }),
                    SessionChange::RemoveMacro(m) => serde_json::json!({ "macro": m }),
                    SessionChange::SeedJar(f) => serde_json::json!({ "flow_id": f }),
                    SessionChange::UseJar(on) => serde_json::json!({ "use_jar": on }),
                    _ => serde_json::json!({}),
                };
                let mut args = args;
                args["profile"] = serde_json::json!(profile);
                (change.describe(profile), args)
            }
            Action::SessionMacroRun {
                profile,
                macro_name,
                snapshot,
            } => {
                let c = snapshot.as_ref().expect("snapshot taken before describing");
                let m = c
                    .macros
                    .iter()
                    .find(|m| &m.name == macro_name)
                    .expect("checked before describing");
                for (i, s) in m.steps.iter().enumerate() {
                    extra_requests.push(ApprovalRequest {
                        label: format!("macro {} step {}", m.name, i + 1),
                        target: format!("{} {}", s.url(), s.http_version.as_str()),
                        request_len: s.request.len() as u64,
                        request: s.request.clone(),
                    });
                }
                (
                    format!(
                        "run macro {macro_name:?} of session profile {profile:?}: {} request(s)",
                        m.steps.len()
                    ),
                    serde_json::json!({ "profile": profile, "macro": macro_name }),
                )
            }
            Action::SessionCheckRun {
                profile,
                relogin,
                snapshot,
            } => {
                let c = snapshot.as_ref().expect("snapshot taken before describing");
                let check = c.check.as_ref().expect("checked before describing");
                let s = &check.step;
                extra_requests.push(ApprovalRequest {
                    label: "session check".into(),
                    target: format!("{} {}", s.url(), s.http_version.as_str()),
                    request_len: s.request.len() as u64,
                    request: s.request.clone(),
                });
                if *relogin && let Some(m) = c.macros.iter().find(|m| m.name == check.login) {
                    for (i, s) in m.steps.iter().enumerate() {
                        extra_requests.push(ApprovalRequest {
                            label: format!("macro {} step {}", m.name, i + 1),
                            target: format!("{} {}", s.url(), s.http_version.as_str()),
                            request_len: s.request.len() as u64,
                            request: s.request.clone(),
                        });
                    }
                }
                (
                    format!(
                        "run the session check of session profile {profile:?}{}: {}",
                        if *relogin {
                            ", logging in again when it says logged out"
                        } else {
                            ""
                        },
                        check.describe()
                    ),
                    serde_json::json!({ "profile": profile, "relogin": relogin }),
                )
            }
            Action::WorkflowRun(spec) => {
                let def = spec.resolved.as_ref().expect("resolved before describing");
                if let Some(id) = spec.flow
                    && let Ok((t, req)) = self.resolve_job_source(&JobSource::Flow(id))
                {
                    target = Some(format!(
                        "{}://{}:{} {}",
                        t.scheme.as_str(),
                        t.host,
                        t.port,
                        t.http_version.as_str()
                    ));
                    request = Some(req);
                }
                let on = match (spec.flow, &spec.url) {
                    (Some(f), _) => format!(" on flow {f}"),
                    (None, Some(u)) => format!(" against {u}"),
                    _ => String::new(),
                };
                let policy = def.policy.clone().unwrap_or_default();
                (
                    format!(
                        "run workflow {:?}{on}: {} step(s), up to {} request(s){}; {}",
                        def.name,
                        def.steps.len(),
                        def.max_sends.min(policy.max_requests),
                        match def.commands() {
                            c if c.is_empty() => String::new(),
                            c => format!(", runs extension command(s) {}", c.join(", ")),
                        },
                        policy.describe()
                    ),
                    serde_json::json!({
                        "workflow": def.name,
                        "saved": spec.workflow.is_some(),
                        "flow": spec.flow,
                        "url": spec.url,
                        "params": spec.params,
                        "definition": def,
                    }),
                )
            }
            Action::WorkflowSave(def) => {
                let replaces = self.workflow(&def.name).is_ok();
                (
                    format!(
                        "{} workflow {:?}: {} step(s){}",
                        if replaces { "replace" } else { "save" },
                        def.name,
                        def.steps.len(),
                        if def.acts() {
                            let tools = def.tools();
                            format!(
                                ", sends up to {} request(s) per run{}",
                                def.max_sends,
                                if tools.is_empty() {
                                    String::new()
                                } else {
                                    format!(", starts jobs: {}", tools.join(", "))
                                }
                            )
                        } else {
                            ", never sends".to_string()
                        }
                    ),
                    serde_json::json!({ "definition": def, "replaces": replaces }),
                )
            }
            Action::WorkflowDelete { name } => (
                format!("delete workflow {name:?}"),
                serde_json::json!({ "name": name }),
            ),
            Action::WorkflowCopy { name, save_as } => (
                match save_as {
                    Some(a) => format!("copy built-in workflow {name:?} as {a:?}"),
                    None => format!("copy built-in workflow {name:?} into the saved set"),
                },
                serde_json::json!({ "name": name, "save_as": save_as }),
            ),
            Action::ApiDelete { id } => (
                format!("delete stored API model {id}"),
                serde_json::json!({ "id": id }),
            ),
            Action::ApiInfer(spec) => (
                "build an API model from captured traffic".to_string(),
                serde_json::json!({ "hosts": spec.hosts, "limit": spec.limit }),
            ),
        };
        if let Some((json, requests)) = session_info {
            let n = requests.len();
            summary.push_str(&format!(
                " [session profile {}{}]",
                json["profile"].as_str().unwrap_or_default(),
                if n > 0 {
                    format!(", macros send {n} more request(s) as needed")
                } else {
                    String::new()
                }
            ));
            args["session"] = json;
            extra_requests.extend(requests.into_iter().map(|(label, target, request)| {
                ApprovalRequest {
                    label,
                    target,
                    request_len: request.len() as u64,
                    request,
                }
            }));
        }
        Ok(Approval {
            id: 0,
            actor: actor.to_string(),
            action: action.kind().to_string(),
            class: action.class(),
            // Both quote what the agent gave, which may come from a target:
            // nothing in them may look like a line of the approval itself.
            summary: clip(&visible_line(&summary), 400),
            args,
            target: target.map(|t| visible_line(&t)),
            request_len: request.as_ref().map_or(0, |r| r.len() as u64),
            request,
            cost: u64::from(action.class() == ActionClass::Send),
            budget_warning: None,
            trigger: None,
            profile_uses: Vec::new(),
            replaces: match crate::together::replaced_by(action) {
                Some(thing) => Some((thing, self.change_counter()?)),
                None => None,
            },
            extra_requests,
            state: ApprovalState::Pending,
            created_ms: now_ms(),
            decided_ms: None,
            decided_by: None,
            reason: None,
            outcome: None,
        })
    }

    /// Hold a background workflow run (started by a trigger) for a
    /// person's approval; returns the approval id.
    pub(crate) fn hold_background_run(
        &self,
        actor: &Origin,
        trigger: &str,
        spec: crate::workflows::WorkflowRunSpec,
        cost: u64,
    ) -> Result<u64, Error> {
        let action = Action::WorkflowRun(Box::new(spec));
        let mut approval = self.describe(actor, &action)?;
        approval.cost = cost;
        approval.trigger = Some(trigger.to_string());
        approval.summary = clip(&format!("[trigger {trigger}] {}", approval.summary), 400);
        let uses = self.profile_uses(&action, &approval)?;
        approval.lets_go(uses);
        Ok(self.enqueue(approval, action)?.id)
    }

    fn enqueue(&self, mut approval: Approval, action: Action) -> Result<Approval, Error> {
        let odd = disguised(&approval);
        if !odd.is_empty() {
            // In front, where no long summary cuts it off.
            approval.summary = format!(
                "LETTERS OF ANOTHER ALPHABET in {}: {}",
                odd.join(", "),
                approval.summary
            );
        }
        {
            let mut a = self.agents();
            a.next_id += 1;
            approval.id = a.next_id;
        }
        let actor = Origin::Agent(approval.actor.trim_start_matches("agent:").to_string());
        self.store().append_audit(
            &actor,
            "approval.request",
            &serde_json::json!({
                "id": approval.id,
                "action": approval.action,
                "summary": approval.summary,
                "args": approval.args,
                "target": approval.target,
                "request_len": approval.request.as_ref().map(|r| r.len()),
                "request_sha256": approval.request.as_deref().map(hex_sha256),
                "extra_requests": approval.extra_requests.iter().map(|r| serde_json::json!({
                    "label": r.label,
                    "target": r.target,
                    "request_sha256": hex_sha256(&r.request),
                })).collect::<Vec<_>>(),
                "cost": approval.cost,
            }),
            "pending",
        )?;
        self.agents().queue.insert(
            approval.id,
            Entry {
                approval: approval.clone(),
                action: Some(action),
            },
        );
        tracing::info!(id = approval.id, actor = %approval.actor, action = %approval.action, "approval requested");
        self.publish(
            &actor,
            EventKind::ApprovalRequested {
                id: approval.id,
                action: approval.action.clone(),
                summary: approval.summary.clone(),
            },
        );
        Ok(approval)
    }

    /// Approvals, newest first, without request bytes. `pending_only`
    /// leaves out decided ones (the last [`KEEP_DECIDED`] are kept).
    pub fn approvals(&self, pending_only: bool) -> Vec<Approval> {
        let mut state = self.agents();
        let mut out: Vec<Approval> = state
            .queue
            .values()
            .rev()
            .filter(|e| !pending_only || e.approval.state == ApprovalState::Pending)
            .map(|e| {
                let mut a = e.approval.clone();
                a.request = None;
                for r in &mut a.extra_requests {
                    r.request = Vec::new();
                }
                a
            })
            .collect();
        for a in &mut out {
            a.budget_warning = state.budget_warning(a);
        }
        out
    }

    /// One approval with its request bytes.
    pub fn approval(&self, id: u64) -> Result<Approval, Error> {
        let mut state = self.agents();
        let mut a = state
            .queue
            .get(&id)
            .map(|e| e.approval.clone())
            .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no approval {id}")))?;
        a.budget_warning = state.budget_warning(&a);
        Ok(a)
    }

    /// Approve a pending action and run it exactly as requested, as its
    /// agent (the agent stays the actor of what it causes; the approval is
    /// audited with the approver). Budget and kill switch still apply, and
    /// scope is checked as for any send. Returns the decided approval with
    /// its outcome. A tester approves what their own agents ask for, a lead
    /// everything.
    pub async fn approve(self: &Arc<Self>, actor: &Origin, id: u64) -> Result<Approval, Error> {
        person_only(actor, Role::Tester, "approve actions")?;
        Self::may_decide(actor, &self.approval(id)?, "approve actions")?;
        // What it replaces may be another version by now than the one the
        // agent and the person looked at.
        let replaces = self
            .agents()
            .queue
            .get(&id)
            .filter(|e| e.approval.state == ApprovalState::Pending)
            .and_then(|e| e.approval.replaces.clone());
        let _saving = match &replaces {
            Some((thing, seen)) => {
                let turn = self.saving().await;
                self.based_on(thing, *seen).map_err(|e| {
                    Error::new(
                        e.code,
                        format!("approval {id} stays pending: {}", e.message),
                    )
                })?;
                Some(turn)
            }
            None => None,
        };
        let (approval, mut action) = {
            let mut a = self.agents();
            let e = a
                .queue
                .get_mut(&id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no approval {id}")))?;
            if e.approval.state != ApprovalState::Pending {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!("approval {id} is already {}", e.approval.state.as_str()),
                ));
            }
            if let Some(action) = &e.action {
                let agent = crate::jobs::parse_actor(&e.approval.actor);
                self.within_person(&agent, action)?;
            }
            // Take the budget before the approval is decided: a send that no
            // longer fits (other sends used the budget while it waited, or
            // the kill switch is on) is refused and stays pending, so the
            // person can raise the budget, wait, or reject it.
            let (who, class, cost) = (e.approval.actor.clone(), e.approval.class, e.approval.cost);
            // A background run's requests count against its workflow's
            // daily cap, not an agent's budget; the kill switch still holds.
            let admitted = if e.approval.trigger.is_some() {
                if a.policy.stopped {
                    Err(Error::permission_denied("agents are stopped (kill switch)"))
                } else {
                    Ok(())
                }
            } else {
                a.admit_run(&who, class, cost)
            };
            if let Err(err) = admitted {
                return Err(Error::permission_denied(format!(
                    "approval {id} stays pending: {}",
                    err.message
                )));
            }
            let e = a.queue.get_mut(&id).expect("checked above");
            e.approval.state = ApprovalState::Approved;
            e.approval.decided_ms = Some(now_ms());
            e.approval.decided_by = Some(actor.to_string());
            let action = e
                .action
                .take()
                .expect("pending approvals hold their action");
            (e.approval.clone(), action)
        };
        let agent = Origin::Agent(approval.actor.trim_start_matches("agent:").to_string());
        self.store().append_audit(
            actor,
            "approval.approve",
            &serde_json::json!({
                "id": id,
                "agent": approval.actor,
                "action": approval.action,
                "summary": approval.summary,
                "request_sha256": approval.request.as_deref().map(hex_sha256),
            }),
            "ok",
        )?;
        self.approve_names(&hosts_of(&approval));
        self.allow_profile_uses(actor, &approval.profile_uses);
        match &mut action {
            Action::WorkflowRun(s) => s.tokens_approved = true,
            Action::ExtensionCommand(s) => s.tokens_approved = true,
            _ => {}
        }
        let result = self.execute(&agent, action).await;
        let outcome = outcome_of(&result);
        let _ = self.store().append_audit(
            &agent,
            "approval.result",
            &serde_json::json!({
                "id": id,
                "action": approval.action,
                "code": outcome.code,
                "message": outcome.message,
                "flow_id": outcome.flow_id,
            }),
            outcome.code.as_deref().unwrap_or("ok"),
        );
        let done = {
            let mut a = self.agents();
            let e = a.queue.get_mut(&id).expect("approval stays while it runs");
            e.approval.outcome = Some(outcome);
            let done = e.approval.clone();
            a.trim_decided();
            done
        };
        self.publish(
            actor,
            EventKind::ApprovalDecided {
                id,
                state: done.state.as_str().to_string(),
                reason: None,
            },
        );
        Ok(done)
    }

    /// Reject a pending action; `reason` is shown to the agent. Like the kill
    /// switch, this needs no passphrase.
    pub fn reject(&self, actor: &Origin, id: u64, reason: &str) -> Result<Approval, Error> {
        let actor = &lock::plain(actor);
        if !lock::is_locked(actor) {
            person_only(actor, Role::Tester, "reject actions")?;
            Self::may_decide(actor, &self.approval(id)?, "reject actions")?;
        }
        let done = {
            let mut a = self.agents();
            let e = a
                .queue
                .get_mut(&id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no approval {id}")))?;
            if e.approval.state != ApprovalState::Pending {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    format!("approval {id} is already {}", e.approval.state.as_str()),
                ));
            }
            e.approval.state = ApprovalState::Rejected;
            e.approval.decided_ms = Some(now_ms());
            e.approval.decided_by = Some(actor.to_string());
            e.approval.reason = Some(reason.trim().to_string()).filter(|r| !r.is_empty());
            e.action = None;
            let done = e.approval.clone();
            a.trim_decided();
            done
        };
        self.store().append_audit(
            actor,
            "approval.reject",
            &serde_json::json!({
                "id": id,
                "agent": done.actor,
                "action": done.action,
                "summary": done.summary,
                "reason": done.reason,
            }),
            "ok",
        )?;
        self.publish(
            actor,
            EventKind::ApprovalDecided {
                id,
                state: "rejected".into(),
                reason: done.reason.clone(),
            },
        );
        Ok(done)
    }

    /// Reject everything pending (kill switch, daemon stop).
    pub(crate) fn reject_all_pending(&self, actor: &Origin, reason: &str) {
        let ids: Vec<u64> = self
            .agents()
            .queue
            .values()
            .filter(|e| e.approval.state == ApprovalState::Pending)
            .map(|e| e.approval.id)
            .collect();
        for id in ids {
            // A person stopping agents, or the daemon itself.
            let by = if matches!(actor, Origin::Agent(_)) && !lock::is_locked(actor) {
                &Origin::System
            } else {
                actor
            };
            let _ = self.reject(by, id, reason);
        }
    }

    /// Run an action now, as `actor`.
    #[allow(clippy::type_complexity)]
    async fn execute(self: &Arc<Self>, actor: &Origin, action: Action) -> Result<Outcome, Error> {
        // Again here: an approved action may run after its module was
        // switched off.
        if let Some(m) = action.module() {
            self.require_module(m)?;
        }
        let blocking = |f: Box<dyn FnOnce(&Engine) -> Result<Outcome, Error> + Send>| {
            let engine = self.clone();
            async move {
                tokio::task::spawn_blocking(move || f(&engine))
                    .await
                    .map_err(|e| Error::internal(e.to_string()))?
            }
        };
        let a = actor.clone();
        match action {
            Action::ReplaySend {
                session,
                opts,
                snapshot,
            } => {
                let r = match snapshot {
                    Some(s) => self.send_replay_snapshot(actor, *s, opts).await?,
                    None => self.send_replay(actor, &session, opts).await?,
                };
                Ok(Outcome::ReplaySent(Box::new(r)))
            }
            Action::ReplayDelete { session } => {
                blocking(Box::new(move |e| {
                    e.delete_replay_session(&a, &session)
                        .map(Outcome::ReplayDeleted)
                }))
                .await
            }
            Action::ReplayReopen { session } => {
                blocking(Box::new(move |e| {
                    e.reopen_replay_session(&a, &session)
                        .map(Outcome::ReplayReopened)
                }))
                .await
            }
            Action::ReplayCreate {
                name,
                source,
                collection,
            } => {
                blocking(Box::new(move |e| {
                    let name = name.as_deref();
                    let (session, notes) = match source {
                        ReplayCreateSource::Build(src) => (
                            e.create_replay_session_in(&a, name, src, &collection)?,
                            Vec::new(),
                        ),
                        ReplayCreateSource::Text(text) => {
                            e.paste_replay_session(&a, name, &text, &collection)?
                        }
                    };
                    Ok(Outcome::ReplaySaved {
                        session: Box::new(session),
                        notes,
                    })
                }))
                .await
            }
            Action::ReplayUpdate { session, edit } => {
                blocking(Box::new(move |e| {
                    let s = e.update_replay_session(&a, &session, *edit)?;
                    Ok(Outcome::ReplaySaved {
                        session: Box::new(s),
                        notes: Vec::new(),
                    })
                }))
                .await
            }
            Action::ReplayDefaultsSet(settings) => {
                blocking(Box::new(move |e| {
                    e.set_replay_defaults(&a, &settings)
                        .map(|s| Outcome::ReplayDefaults(Box::new(s)))
                }))
                .await
            }
            Action::InterceptSet(s) => {
                blocking(Box::new(move |e| {
                    e.set_intercept(&a, s).map(Outcome::Intercept)
                }))
                .await
            }
            Action::InterceptForward {
                id,
                raw,
                update_content_length,
                decoded,
                hold_response,
            } => {
                let opts = crate::hooks::ForwardOptions {
                    edited: raw,
                    update_content_length,
                    decoded,
                    hold_response,
                };
                blocking(Box::new(move |e| {
                    e.forward_intercepted_with(&a, id, opts)
                        .map(Outcome::Released)
                }))
                .await
            }
            Action::InterceptDrop { id } => {
                blocking(Box::new(move |e| {
                    e.drop_intercepted(&a, id).map(Outcome::Released)
                }))
                .await
            }
            Action::RuleAdd(spec) => {
                blocking(Box::new(move |e| {
                    e.add_match_replace_rule(&a, spec).map(Outcome::Rule)
                }))
                .await
            }
            Action::RuleUpdate { id, spec } => {
                blocking(Box::new(move |e| {
                    e.update_match_replace_rule(&a, id, spec).map(Outcome::Rule)
                }))
                .await
            }
            Action::RuleMove { id, position } => {
                blocking(Box::new(move |e| {
                    e.move_match_replace_rule(&a, id, position)
                        .map(|rules| Outcome::Rules { rules })
                }))
                .await
            }
            Action::RuleDelete { id } => {
                blocking(Box::new(move |e| {
                    e.delete_match_replace_rule(&a, id)
                        .map(|()| Outcome::RuleDeleted { id })
                }))
                .await
            }
            Action::WsRuleAdd(spec) => {
                blocking(Box::new(move |e| {
                    e.add_ws_match_replace_rule(&a, spec).map(Outcome::WsRule)
                }))
                .await
            }
            Action::WsRuleUpdate { id, spec } => {
                blocking(Box::new(move |e| {
                    e.update_ws_match_replace_rule(&a, id, spec)
                        .map(Outcome::WsRule)
                }))
                .await
            }
            Action::WsRuleMove { id, position } => {
                blocking(Box::new(move |e| {
                    e.move_ws_match_replace_rule(&a, id, position)
                        .map(|rules| Outcome::WsRules { rules })
                }))
                .await
            }
            Action::WsRuleDelete { id } => {
                blocking(Box::new(move |e| {
                    e.delete_ws_match_replace_rule(&a, id)
                        .map(|()| Outcome::WsRuleDeleted { id })
                }))
                .await
            }
            Action::FuzzStart(spec) => {
                let engine = self.clone();
                tokio::task::spawn_blocking(move || engine.start_fuzz(&a, *spec))
                    .await
                    .map_err(|e| Error::internal(e.to_string()))?
                    .map(|j| Outcome::Job(Box::new(j)))
            }
            Action::FuzzContinue { id } => {
                let engine = self.clone();
                tokio::task::spawn_blocking(move || engine.continue_fuzz(&a, id))
                    .await
                    .map_err(|e| Error::internal(e.to_string()))?
                    .map(|j| Outcome::Job(Box::new(j)))
            }
            Action::RaceStart(spec) => {
                let engine = self.clone();
                tokio::task::spawn_blocking(move || engine.start_race(&a, *spec))
                    .await
                    .map_err(|e| Error::internal(e.to_string()))?
                    .map(|j| Outcome::Job(Box::new(j)))
            }
            Action::ActiveScanStart(spec) => {
                let engine = self.clone();
                tokio::task::spawn_blocking(move || engine.start_active(&a, *spec))
                    .await
                    .map_err(|e| Error::internal(e.to_string()))?
                    .map(|j| Outcome::Job(Box::new(j)))
            }
            Action::ScriptAttackStart(spec) => self
                .start_script(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::CrawlStart(spec) => self
                .start_crawl(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::BrowserCrawlStart(spec) => self
                .start_browser_crawl(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::DomScanStart(spec) => self
                .start_dom_scan(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::DiscoverStart(spec) => self
                .start_discovery(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::MineStart(spec) => self
                .start_mine(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::PlaybookStart(spec) => self
                .start_playbook(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::OAuthRedirectStart(spec) => self
                .start_oauth_redirect(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::ApiUndocumentedStart(spec) => self
                .start_api_undocumented(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::GraphqlScanStart(spec) => self
                .start_graphql_scan(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::GrpcReflectStart(spec) => self
                .start_grpc_reflect(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::ApiAuthzStart(spec) => self
                .start_api_authz(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::VulnConfirmStart(req) => self
                .start_confirm(&a, *req)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::VersionProbeStart(req) => self
                .start_version_probe(&a, *req)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::ApiAuthzPolicySet { api, policy } => {
                blocking(Box::new(move |e| {
                    e.set_api_authz_policy(&a, api, policy)
                        .map(Outcome::ApiAuthzPolicy)
                }))
                .await
            }
            Action::SmuggleScanStart(spec) => self
                .start_smuggle(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::UploadScanStart(spec) => self
                .start_upload_scan(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::RetestStart(spec) => self
                .start_retest(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::JsChunkFetch(spec) => self
                .start_js_chunk_fetch(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::JsMapFetch(spec) => self
                .start_js_map_fetch(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::SequencerCapture(spec) => self
                .start_capture(&a, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::CompareIdentities(spec) => self
                .compare_identities(&a, *spec)
                .await
                .map(|r| Outcome::Compare(Box::new(r))),
            Action::AccessScan(spec) => self
                .access_scan(&a, *spec)
                .await
                .map(|r| Outcome::Access(Box::new(r))),
            Action::HorizontalScan(spec) => self
                .horizontal_scan(&a, *spec)
                .await
                .map(|r| Outcome::Horizontal(Box::new(r))),
            Action::VerticalScan(spec) => self
                .vertical_scan(&a, *spec)
                .await
                .map(|r| Outcome::Vertical(Box::new(r))),
            Action::WsReplay(spec) => self
                .ws_replay(&a, *spec)
                .await
                .map(|r| Outcome::WsReplayed(Box::new(r))),
            Action::TemplateScanStart(spec) => self
                .start_template_scan(&a, *spec)
                .await
                .map(|j| Outcome::Job(Box::new(j))),
            Action::ScopeCheck { host, port, path } => self
                .check(&host, port, path.as_deref())
                .await
                .map(|r| Outcome::ScopeChecked(Box::new(r))),
            Action::ApiImport { spec, .. } => self
                .import_api(&a, *spec)
                .await
                .map(|r| Outcome::Imported(Box::new(r))),
            Action::TemplateDirsSet { dirs } => {
                blocking(Box::new(move |e| {
                    e.set_template_dirs(&a, dirs)
                        .map(|s| Outcome::TemplateSettings(Box::new(s)))
                }))
                .await
            }
            Action::JobControl { id, op } => {
                blocking(Box::new(move |e| {
                    e.control_job(&a, id, op).map(|j| Outcome::Job(Box::new(j)))
                }))
                .await
            }
            Action::FindingSetStatus { id, status, note } => {
                blocking(Box::new(move |e| {
                    e.set_finding_status(&a, id, status, note.as_deref())
                        .map(|f| Outcome::Finding(Box::new(f)))
                }))
                .await
            }
            Action::FindingAdd(r) => {
                blocking(Box::new(move |e| {
                    e.record_finding(&a, &r)
                        .map(|f| Outcome::Finding(Box::new(f)))
                }))
                .await
            }
            Action::FindingEdit(f) => {
                blocking(Box::new(move |e| {
                    e.edit_finding(&a, &f)
                        .map(|f| Outcome::Finding(Box::new(f)))
                }))
                .await
            }
            Action::JobsDelete { ids } => {
                blocking(Box::new(move |e| {
                    e.delete_jobs(&a, ids.as_deref())
                        .map(|r| Outcome::JobsDeleted(Box::new(r)))
                }))
                .await
            }
            Action::OrganizerDelete { id } => {
                blocking(Box::new(move |e| {
                    e.organizer_delete(&a, id)
                        .map(|()| Outcome::OrganizerDeleted {
                            item: Some(id),
                            collection: None,
                        })
                }))
                .await
            }
            Action::OrganizerDeleteCollection { name } => {
                blocking(Box::new(move |e| {
                    e.organizer_delete_collection(&a, &name)
                        .map(|()| Outcome::OrganizerDeleted {
                            item: None,
                            collection: Some(name),
                        })
                }))
                .await
            }
            Action::NoteEdit { id, edit } => {
                blocking(Box::new(move |e| {
                    e.edit_note(&a, id, &edit)
                        .map(|n| Outcome::Note(Box::new(n)))
                }))
                .await
            }
            Action::NoteDelete { id } => {
                blocking(Box::new(move |e| {
                    e.delete_note(&a, id)
                        .map(|n| Outcome::NoteDeleted(Box::new(n)))
                }))
                .await
            }
            Action::ExtensionCommand(spec) => {
                let engine = self.clone();
                tokio::task::spawn_blocking(move || {
                    engine
                        .run_extension_command(&a, *spec)
                        .map(|r| Outcome::ExtensionCommand(Box::new(r)))
                })
                .await
                .map_err(|e| Error::internal(e.to_string()))?
            }
            Action::ExtensionSet { id, enabled } => {
                blocking(Box::new(move |e| {
                    e.set_extension_enabled(&a, &id, enabled)
                        .map(|x| Outcome::Extension(Box::new(x)))
                }))
                .await
            }
            Action::ModuleSet { id, enabled } => {
                blocking(Box::new(move |e| {
                    e.set_module_enabled(&a, &id, enabled)
                        .map(|m| Outcome::Module(Box::new(m)))
                }))
                .await
            }
            Action::InterceptSkip(skip) => {
                blocking(Box::new(move |e| {
                    e.skip_intercept(&a, &skip)
                        .map(|r| Outcome::InterceptRules(Box::new(r)))
                }))
                .await
            }
            Action::InterceptRelease { ids, drop } => {
                blocking(Box::new(move |e| {
                    e.release_intercepted(&a, &ids, drop)
                        .map(Outcome::ReleasedMany)
                }))
                .await
            }
            Action::InterceptRulesSet(rules) => {
                blocking(Box::new(move |e| {
                    e.set_intercept_rules(&a, rules)
                        .map(|r| Outcome::InterceptRules(Box::new(r)))
                }))
                .await
            }
            Action::HighlightRulesSet(rules) => {
                blocking(Box::new(move |e| {
                    e.set_highlight_rules(&a, rules)
                        .map(|r| Outcome::Highlight(Box::new(r)))
                }))
                .await
            }
            Action::SuppressRulesSet(rules) => {
                blocking(Box::new(move |e| {
                    e.set_suppress_rules(&a, rules)
                        .map(|r| Outcome::Suppress(Box::new(r)))
                }))
                .await
            }
            Action::CheckSet { id, enabled } => {
                blocking(Box::new(move |e| {
                    e.set_check_enabled(&a, &id, enabled)
                        .map(|c| Outcome::Check(Box::new(c)))
                }))
                .await
            }
            Action::SessionChange { profile, change } => {
                blocking(Box::new(move |e| {
                    e.change_session(&a, &profile, change)
                        .map(|p| Outcome::Session(Box::new(p)))
                }))
                .await
            }
            Action::SessionMacroRun {
                profile,
                macro_name,
                snapshot,
            } => self
                .run_session_macro(actor, &profile, &macro_name, snapshot)
                .await
                .map(|r| Outcome::MacroRun(Box::new(r))),
            Action::SessionCheckRun {
                profile,
                relogin,
                snapshot,
            } => self
                .run_session_check(actor, &profile, relogin, snapshot)
                .await
                .map(|r| Outcome::CheckRun(Box::new(r))),
            Action::WorkflowRun(spec) if spec.detach => self
                .start_workflow_run(actor, *spec)
                .map(|j| Outcome::Job(Box::new(j))),
            Action::WorkflowRun(spec) => self
                .run_workflow(actor, *spec)
                .await
                .map(|r| Outcome::WorkflowRan(Box::new(r))),
            Action::WorkflowSave(def) => {
                blocking(Box::new(move |e| {
                    e.save_workflow(&a, &def)
                        .map(|w| Outcome::Workflow(Box::new(w)))
                }))
                .await
            }
            Action::WorkflowDelete { name } => {
                blocking(Box::new(move |e| {
                    e.delete_workflow(&a, &name)
                        .map(|w| Outcome::WorkflowDeleted(Box::new(w)))
                }))
                .await
            }
            Action::WorkflowCopy { name, save_as } => {
                blocking(Box::new(move |e| {
                    e.copy_builtin_workflow(&a, &name, save_as.as_deref())
                        .map(|w| Outcome::Workflow(Box::new(w)))
                }))
                .await
            }
            Action::ApiDelete { id } => {
                blocking(Box::new(move |e| {
                    e.delete_api(&a, id)
                        .map(|s| Outcome::ApiDeleted(Box::new(s)))
                }))
                .await
            }
            Action::ApiInfer(spec) => {
                blocking(Box::new(move |e| {
                    e.infer_api(&a, &spec).map(Outcome::ApiInferred)
                }))
                .await
            }
        }
    }
}

/// Interception rule rows in one line for an approval: `domain ~ /acme/,
/// or not method ~ /^get$/` (off rows marked, at most 20).
fn describe_rows(rows: &[crate::intercept_rules::InterceptRule]) -> String {
    if rows.is_empty() {
        return "none".into();
    }
    rows.iter()
        .take(20)
        .enumerate()
        .map(|(i, r)| {
            let join = match (i, r.join) {
                (0, _) => "",
                (_, crate::intercept_rules::Join::And) => "and ",
                (_, crate::intercept_rules::Join::Or) => "or ",
            };
            let not = if r.negate { "not " } else { "" };
            let cond = if r.field.is_flag() {
                String::new()
            } else {
                format!(" ~ /{}/", r.condition.chars().take(80).collect::<String>())
            };
            let off = if r.enabled { "" } else { " (off)" };
            format!("{join}{not}{}{cond}{off}", r.field.as_str())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(mode: PolicyMode, max: u32) -> AgentPolicy {
        AgentPolicy {
            mode,
            max_requests_per_hour: max,
            ..AgentPolicy::default()
        }
    }

    #[test]
    fn verdicts() {
        use ActionClass::*;
        let ask = policy(PolicyMode::Ask, 2);
        assert_eq!(verdict(&ask, Send, 0), Verdict::Ask);
        assert_eq!(verdict(&ask, Change, 99), Verdict::Ask);
        assert!(
            matches!(verdict(&ask, Send, 2), Verdict::Refuse(m) if m.contains("budget exhausted"))
        );
        let auto = policy(PolicyMode::Auto, 2);
        assert_eq!(verdict(&auto, Send, 1), Verdict::Run);
        assert!(matches!(verdict(&auto, Send, 2), Verdict::Refuse(_)));
        // The budget counts sends only.
        assert_eq!(verdict(&auto, Change, 2), Verdict::Run);
        // 0 means no limit.
        assert_eq!(
            verdict(&policy(PolicyMode::Auto, 0), Send, 10_000),
            Verdict::Run
        );
        let mut stopped = auto.clone();
        stopped.stopped = true;
        stopped.stopped_by = Some("user:t".into());
        stopped.stop_reason = Some("lunch".into());
        assert_eq!(
            verdict(&stopped, Change, 0),
            Verdict::Refuse("agents are stopped (kill switch) by user:t: lunch".into())
        );
    }

    #[test]
    fn jobs_cost_their_planned_requests() {
        use ActionClass::*;
        let auto = policy(PolicyMode::Auto, 100);
        assert_eq!(verdict_for(&auto, Send, 40, 60), Verdict::Run);
        assert!(
            matches!(verdict_for(&auto, Send, 41, 60), Verdict::Refuse(m) if m.contains("plans 60 requests"))
        );
        // Stopping or pausing one's own job never waits, even in ask mode.
        assert_eq!(verdict(&policy(PolicyMode::Ask, 1), Halt, 5), Verdict::Run);
        let mut s = AgentState::new(policy(PolicyMode::Auto, 10));
        s.admit_run("agent:a", Send, 7).unwrap();
        assert_eq!(s.used("agent:a", now_ms()), 7);
        assert!(s.admit_run("agent:a", Send, 4).is_err());
        s.admit_run("agent:a", Send, 3).unwrap();
    }

    #[test]
    fn default_policy_asks() {
        let p = AgentPolicy::default();
        assert_eq!(p.mode, PolicyMode::Ask);
        assert_eq!(p.max_requests_per_hour, DEFAULT_MAX_REQUESTS_PER_HOUR);
        assert!(!p.stopped);
        assert_eq!(PolicyMode::parse("auto").unwrap(), PolicyMode::Auto);
        assert!(PolicyMode::parse("yolo").is_err());
    }

    #[test]
    fn ledger_is_a_rolling_hour() {
        let mut s = AgentState::new(policy(PolicyMode::Auto, 2));
        s.admit_run("agent:a", ActionClass::Send, 1).unwrap();
        s.admit_run("agent:a", ActionClass::Send, 1).unwrap();
        let e = s.admit_run("agent:a", ActionClass::Send, 1).unwrap_err();
        assert_eq!(e.code, ErrorCode::PermissionDenied);
        // Per agent.
        s.admit_run("agent:b", ActionClass::Send, 1).unwrap();
        // Changes are not counted.
        s.admit_run("agent:a", ActionClass::Change, 0).unwrap();
        // Age the entries past the hour.
        for t in s.ledger.get_mut("agent:a").unwrap().iter_mut() {
            *t -= HOUR_MS + 1;
        }
        assert_eq!(s.used("agent:a", now_ms()), 0);
        s.admit_run("agent:a", ActionClass::Send, 1).unwrap();
    }

    #[test]
    fn agents_cannot_do_human_only_things() {
        assert!(human_only(&Origin::User("t".into()), "x").is_ok());
        assert!(human_only(&Origin::System, "x").is_ok());
        let member = |role| Origin::Member {
            name: "t".into(),
            role,
        };
        assert!(human_only(&member(Role::Lead), "x").is_ok());
        for role in [Role::Viewer, Role::Tester] {
            let e = human_only(&member(role), "change scope").unwrap_err();
            assert_eq!(e.code, ErrorCode::PermissionDenied);
            assert!(e.message.contains("needs the role lead"), "{e}");
        }
        assert!(person_only(&member(Role::Tester), Role::Tester, "x").is_ok());
        assert!(person_only(&member(Role::Viewer), Role::Tester, "x").is_err());
        let e = human_only(&Origin::Agent("a".into()), "approve actions").unwrap_err();
        assert_eq!(e.code, ErrorCode::PermissionDenied);
    }

    #[test]
    fn refused_send_outcome_names_its_flow() {
        let o = outcome_of(&Err(Error::out_of_scope(
            "evil.test is not in scope (recorded as flow 12)",
        )));
        assert!(!o.ok);
        assert_eq!(o.code.as_deref(), Some("out_of_scope"));
        assert_eq!(o.flow_id, Some(12));
        assert_eq!(outcome_of(&Err(Error::invalid("x"))).flow_id, None);
    }
}
