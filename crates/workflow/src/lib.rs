//! Workflows: small directed graphs of steps, stored as data, that extract,
//! decode, transform, branch, send and raise findings. They are the no-code
//! extension point of OxyTalon (docs/design.md, "Workflows").
//!
//! This crate is pure: it parses and checks a [`Workflow`], compiles it and
//! runs it ([`run::run`]) against a [`run::Host`], the only way out. The
//! engine's host sends through the scope-checked connector, records flows
//! and findings and enforces budgets and approval; a test host answers from
//! memory.
//!
//! A workflow is JSON:
//!
//! ```json
//! {
//!   "name": "jwt-none",
//!   "description": "Replay the request with an unsigned JWT",
//!   "max_sends": 1,
//!   "steps": [
//!     {"id": "tok", "op": "extract", "from": "request", "header": "authorization",
//!      "regex": "Bearer (.+)", "group": 1, "into": "jwt"},
//!     {"op": "branch", "when": {"var": "jwt", "exists": false}, "then": "end"},
//!     {"op": "send", "request": "{{request}}", "into": "reply"},
//!     {"op": "finding", "if": {"var": "reply.status", "equals": "200"},
//!      "check": "jwt-none", "title": "Unsigned JWT accepted", "severity": "high"},
//!     {"id": "end", "op": "stop"}
//!   ]
//! }
//! ```
//!
//! Steps run in order; `branch` jumps by step id, `next` on any step jumps
//! after it, and every step may carry an `if` that skips it when false.
//! Values are bytes. Templates (`"{{name}}"`, `"{{name|base64}}"`) insert
//! variables, with Decoder codecs as filters. A variable that holds an HTTP
//! message also offers `name.head`, `name.body`, `name.status`,
//! `name.method`, `name.path` and `name.header.NAME`.

use std::collections::{BTreeMap, BTreeSet};

use oxytalon_model::{Confidence, Error, Severity};
use serde::{Deserialize, Serialize};

pub mod chain;
pub mod cond;
pub mod library;
pub mod policy;
pub mod ports;
pub mod run;
pub mod script;
pub mod template;

#[cfg(test)]
mod tests;

pub use cond::Condition;
pub use library::{Builtin, PLAYBOOKS, builtin, builtins};
pub use policy::{Approval, Policy};
pub use ports::{Port, PortType};
pub use run::{
    Checkpoint, ColorMark, CommandDone, CommandRequest, ConsoleRequest, Control, FindingDone, Host,
    HostError, JobDone, JobRequest, PipeRequest, RaisedFinding, ReadRequest, Report, RunInput,
    RunOptions, RunStatus, SendRecord, SendRequest, Sent, ShellRequest, TraceStep, VarView, run,
    run_offline, run_sync, run_with,
};
pub use template::Template;

/// The workflow format this build reads and writes.
pub const FORMAT: u32 = 1;
/// Most steps in one workflow.
pub const MAX_STEPS: usize = 100;
/// Most steps executed in one run (loops through `branch` count each pass).
pub const MAX_EXECUTED: u32 = 1_000;
/// Default and largest number of requests one run may send.
pub const DEFAULT_SENDS: u32 = 10;
pub const MAX_SENDS: u32 = 100_000;

/// The tools a `job` step can start.
pub const JOB_TOOLS: &[&str] = &[
    "crawl",
    "browser_crawl",
    "discover",
    "mine",
    "active_scan",
    "dom_scan",
    "fuzz",
    "template_scan",
    "smuggle",
    "api_authz",
    "js_map_fetch",
    "js_chunk_fetch",
    "api_undocumented",
    "api_rematch",
    "api_infer",
];
/// Largest value a variable may hold; longer results are an error.
pub const VALUE_MAX: usize = 4 * 1024 * 1024;
/// Largest workflow definition, as JSON.
pub const DEFINITION_MAX: usize = 256 * 1024;
/// Longest name of a workflow, step or variable.
pub const NAME_MAX: usize = 64;
/// Longest regex source.
pub const REGEX_MAX: usize = 4 * 1024;
/// Compiled regex size limit (bytes of the program).
pub const REGEX_SIZE_LIMIT: usize = 1024 * 1024;

/// Largest coordinate of a step's editor position.
pub const POS_MAX: f32 = 1_000_000.0;

/// The named colours a `color` step takes (besides `#rrggbb` and `none`):
/// the Organizer's and History's highlight colours.
pub const COLORS: [&str; 9] = [
    "red", "orange", "yellow", "green", "cyan", "blue", "pink", "magenta", "gray",
];

/// Longest shell command of a `shell` step.
pub const SHELL_COMMAND_MAX: usize = 4 * 1024;

/// Longest id of a saved external tool (a `pipe` step's `tool`).
pub const PIPE_ID_MAX: usize = 32;

/// Whether `id` can name a saved external tool.
pub fn is_pipe_id(id: &str) -> bool {
    (1..=PIPE_ID_MAX).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Most arguments a `console` step's argv form may carry (argv[0] included).
pub const MAX_CONSOLE_ARGS: usize = 64;

/// Most items an `each` step walks through.
pub const MAX_ITEMS: usize = 1_000;

/// Most data-flow connections in one workflow.
pub const MAX_CONNECTIONS: usize = 200;

/// Variables every run may have, set from the input.
pub const INPUTS: [&str; 4] = ["request", "response", "target", "payload"];

/// A workflow definition, as stored and exchanged.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    /// 1-64 of `A-Z a-z 0-9 _ -`, not only digits. Findings are named
    /// `workflow/<name>/<check>`.
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default = "format_default")]
    pub format: u32,
    /// Requests one run may send. 0 means the workflow never sends.
    #[serde(default = "sends_default")]
    pub max_sends: u32,
    /// Named parameters a caller may set (`--var name=value`), with their
    /// defaults. A parameter without a default must be given.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, Option<String>>,
    /// What a run may send (see [`policy`]). Absent: the default policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    /// Which right-click menus offer the workflow, and under what label.
    /// Absent: clients list it under "Custom workflows".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub menu: Option<Menu>,
    /// Keep the cookies responses set, for the rest of the run: a send gets
    /// the ones its URL takes, in place of a cookie of the same name written
    /// in the request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cookies: bool,
    pub steps: Vec<Step>,
    /// Typed data-flow wires between step ports (the graph editor). Each is
    /// lowered to a template at [`Workflow::compile`] time, so an empty list
    /// (the default) leaves a workflow exactly as it was. See [`ports`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<DataLink>,
}

/// One end of a data-flow connection: a step (by its `id`) and one of its
/// ports (see [`ports::inputs`] / [`ports::outputs`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRef {
    pub step: String,
    pub port: String,
}

/// A wire from one step's output port to another step's input port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataLink {
    pub from: PortRef,
    pub to: PortRef,
}

/// At most this many characters in a menu label.
pub const MENU_LABEL_MAX: usize = 60;

/// What a right-click menu was opened on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MenuTarget {
    /// A recorded request (a flow).
    Request,
    Finding,
    /// A route: a site map node or an API operation.
    Endpoint,
    /// A job's result, such as a Fuzzer row.
    Result,
}

impl MenuTarget {
    pub const ALL: [MenuTarget; 4] = [
        MenuTarget::Request,
        MenuTarget::Finding,
        MenuTarget::Endpoint,
        MenuTarget::Result,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            MenuTarget::Request => "request",
            MenuTarget::Finding => "finding",
            MenuTarget::Endpoint => "endpoint",
            MenuTarget::Result => "result",
        }
    }
}

/// A workflow's place in the right-click menus. The label may be a
/// `/`-separated path (e.g. `Recon/DNS lookup`); clients group entries into
/// nested submenus by that path, so a one-level menu need not hold everything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Menu {
    /// The menu text, or a `/`-separated folder path ending in the leaf text;
    /// absent means the workflow's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The menus that offer it.
    pub on: Vec<MenuTarget>,
}

impl Menu {
    fn check(&self) -> Result<(), Error> {
        if let Some(l) = &self.label {
            if l.trim().is_empty()
                || l.chars().count() > MENU_LABEL_MAX
                || l.chars().any(char::is_control)
            {
                return Err(Error::invalid(format!(
                    "menu label must be 1 to {MENU_LABEL_MAX} characters on one line"
                )));
            }
            // When the label is a path, every `/`-separated segment must be a
            // real folder or leaf name (no empty segment from `//`, a leading
            // or a trailing `/`).
            if l.contains('/') && l.split('/').any(|seg| seg.trim().is_empty()) {
                return Err(Error::invalid(
                    "menu label path segments (split on '/') must each be non-empty",
                ));
            }
        }
        if self.on.is_empty() {
            return Err(Error::invalid(
                "menu.on names no menu: use request, finding, endpoint or result",
            ));
        }
        let distinct: BTreeSet<_> = self.on.iter().collect();
        if distinct.len() != self.on.len() {
            return Err(Error::invalid("menu.on names a menu twice"));
        }
        Ok(())
    }
}

fn format_default() -> u32 {
    FORMAT
}

fn sends_default() -> u32 {
    DEFAULT_SENDS
}

/// One step: an optional id (a jump target), an optional condition, an
/// optional jump after it, and what it does. Read through
/// [`StepRepr`] so an unknown key is refused (serde's `flatten` would let
/// it through silently).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "StepRepr")]
pub struct Step {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Run the step only when this holds; otherwise go on to the next.
    #[serde(default, rename = "if", skip_serializing_if = "Option::is_none")]
    pub when: Option<Condition>,
    /// The step to go to after this one (default: the following step).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
    /// Where an editor draws the step (`[x, y]`); the run ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pos: Option<[f32; 2]>,
    #[serde(flatten)]
    pub op: Op,
}

/// A step as written: its own keys, and the rest for [`Op`].
#[derive(Deserialize)]
pub struct StepRepr {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "if")]
    when: Option<Condition>,
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    pos: Option<[f32; 2]>,
    #[serde(flatten)]
    rest: serde_json::Map<String, serde_json::Value>,
}

impl TryFrom<StepRepr> for Step {
    type Error = String;

    fn try_from(r: StepRepr) -> Result<Self, String> {
        let op: Op =
            serde_json::from_value(serde_json::Value::Object(r.rest)).map_err(|e| e.to_string())?;
        Ok(Step {
            id: r.id,
            when: r.when,
            next: r.next,
            pos: r.pos,
            op,
        })
    }
}

/// What a step does.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Set a variable from a template.
    Set { var: String, value: String },
    /// Pull a value out of a message held in `from` (a variable), into
    /// `into`. Exactly one of the location fields is given; `regex` may
    /// also narrow a `header`, `cookie`, `json` or `body` value.
    Extract {
        from: String,
        into: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        header: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cookie: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        json: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        form: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        meta: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        regex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<usize>,
        /// Where `regex` alone looks: `all` (head then body, default),
        /// `head` or `body`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part: Option<Part>,
    },
    /// Run Decoder steps (`"base64 decode"`, `"url encode"`, `"sha256"`)
    /// over a template, into a variable.
    Codec {
        input: String,
        ops: Vec<String>,
        into: String,
    },
    /// Replace every match of `regex` in a template's value by `with` (a
    /// template; `$1` refers to groups), into a variable.
    Replace {
        input: String,
        regex: String,
        with: String,
        into: String,
    },
    /// Jump to `then` when the condition holds, else to `else` (or on to
    /// the next step when there is no `else`).
    Branch {
        #[serde(rename = "when", alias = "cond")]
        cond: Condition,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        then: Option<String>,
        #[serde(default, rename = "else", skip_serializing_if = "Option::is_none")]
        otherwise: Option<String>,
    },
    /// Send a request (a template) to `target` (a template URL, default the
    /// input target) and keep the response in `into`.
    Send {
        request: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        into: String,
        /// Set `Content-Length` to the body's length (default true).
        #[serde(default = "yes", skip_serializing_if = "is_true")]
        update_content_length: bool,
    },
    /// Run an extension's command with `params` (a template that renders
    /// JSON text, default `{}`) and keep its output (JSON text) in `into`.
    /// When the command reports an error, the run fails, unless `error`
    /// names a variable for it (then `into` is left unset and the run goes
    /// on). Sends a command makes count against `max_sends`, and a command
    /// of risk send needs its whole `max_sends` left before it starts.
    Command {
        extension: String,
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params: Option<String>,
        into: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Start one of OxyTalon's tools as a job (`crawl`, `browser_crawl`,
    /// `discover`, `mine`, `active_scan`, `dom_scan`), wait for it to end
    /// and keep what it found in `into`, as JSON: `job`, `state`, `sent`,
    /// `flows`, `findings` and the tool's own lists (`urls`, `endpoints`,
    /// `inputs`); read them as `{{into.urls}}` (a list is one item per
    /// line, so `each` walks it). `params` (a template giving a JSON
    /// object) are the tool's options. The tool must be listed in the
    /// policy's `tools`; its requests count against the workflow's budget
    /// and daily cap, and it is cancelled with the workflow. A job that
    /// cannot start or fails ends the run, unless `error` names a variable
    /// for the reason.
    Job {
        tool: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params: Option<String>,
        into: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Read stored findings (a filter in `params`, a template giving a JSON
    /// object: `host`, `check`, `source`, `severity` (lowest), `tiers`,
    /// `statuses`, `job`, `limit`) into `into`, as JSON: `count`, `ids` and
    /// `findings` (objects with `id`, `check`, `title`, `severity`, `tier`,
    /// `url`, `host`, `path`, `param`, `status`, `source`). A read: nothing
    /// is sent.
    Findings {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params: Option<String>,
        into: String,
    },
    /// Read the endpoint inventory (`params` as for `findings`: `host`
    /// (required), `path`, `sources` of `sitemap`, `miner`, `jsminer`,
    /// `limit`) into `into`, as JSON: `count`, `urls`, `flows` (the newest
    /// flow per route, for a scan's `flows`) and `endpoints` (objects with
    /// `source`, `method`, `url`, `path`, `params`, `flow`). A read.
    Endpoints {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params: Option<String>,
        into: String,
    },
    /// Raise a finding, or update the one with the same key (check, host,
    /// path, parameter). `flow` names the message variable whose flow is the
    /// evidence (default: the last response sent, else the input flow).
    /// `mode`: `upsert` (default), `create` (an error when it exists) or
    /// `update` (an error when it does not). Evidence: `flows` (a template
    /// giving more flow ids), `screenshot` (a message variable whose
    /// response page is drawn, offline, and attached), `reproduction` (a
    /// template giving a proof as JSON), `steps` (numbered manual steps,
    /// templates). `verified` (a template giving `confirmed`, `reproduced`,
    /// `inconclusive` or `refuted`) records the workflow's own verification.
    /// `into` gets the finding as JSON (`id`, `new`, `tier`, ...) in runs
    /// that record findings as they go (active runs).
    Finding {
        check: String,
        title: String,
        #[serde(default = "severity_default")]
        severity: Severity,
        #[serde(default = "confidence_default")]
        confidence: Confidence,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        detail: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        param: Option<String>,
        #[serde(default, skip_serializing_if = "FindingMode::is_upsert")]
        mode: FindingMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flows: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        screenshot: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reproduction: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        steps: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verified: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        into: Option<String>,
    },
    /// Walk through a list, one item per pass: each time the step runs it
    /// sets `var` (and `index`, from 0) to the next item and goes on to the
    /// following step; once every item was given it jumps to `done` (and
    /// starts over if it runs again). The loop body ends with a step whose
    /// `next` is this step's id. Items are `items` (templates) or `list` (a
    /// template split on `sep`, default a newline; empty entries dropped).
    Each {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        items: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        list: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sep: Option<String>,
        var: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        index: Option<String>,
        done: String,
    },
    /// Colour a flow in History: `color` is one of [`COLORS`], `#rrggbb`
    /// or `none` (clears the workflow's colour). `flow` names the message
    /// variable whose flow is coloured (default: the input flow, else the
    /// last response sent). The colour is the flow's automatic one, like a
    /// Highlighter rule's: a colour a person gave the flow wins.
    Color {
        color: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
    },
    /// Run a command in the shell of the daemon's host with `input` (a
    /// template, default nothing) on its standard input, and keep its
    /// standard output in `into`. The command is fixed text (no templates:
    /// values reach it only through its input). Off unless a person allows
    /// shell steps in the project; never run for agents. A command that
    /// fails or times out fails the run, unless `error` names a variable
    /// for the reason.
    Shell {
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<String>,
        into: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Pipe `input` (a template) through one of the project's saved
    /// external tools (`pipes.tools`, by id) and keep what the tool wrote in
    /// `into`. The step only names the tool: the program and its arguments
    /// are a person's, kept in the project. Off unless a person allows
    /// pipes; never run for agents. A tool that fails or times out fails
    /// the run, unless `error` names a variable for the reason.
    Pipe {
        tool: String,
        input: String,
        into: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Open a streaming shell console on the daemon's host and go on at once
    /// (the command keeps running in the console). `into` gets the console's
    /// id, so a client — the workflow run panel — can take the person to it.
    /// Like the shell step the command is fixed text, a person must switch
    /// consoles on, and agents never run one.
    Console {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        command: String,
        /// When set, the program and its arguments are spawned directly with
        /// no shell (argv[0] is the program). Each element is a template, so a
        /// value taken from a flow lands as one whole argument and can never
        /// inject a shell command. Mutually exclusive with `command`; pipes
        /// and redirects do not work (there is no shell to read them).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        args: Option<Vec<String>>,
        into: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Run JavaScript in an embedded interpreter with no way out (no
    /// network, files, timers or console). The script sees `vars` (every
    /// variable, as text) and `input` (the rendered `input` template); the
    /// value of its last expression goes into `into` (strings as they are,
    /// other values as JSON; `undefined` and `null` leave it unset). An
    /// exception fails the run, unless `error` names a variable for it.
    Javascript {
        code: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<String>,
        into: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Add a line to the run's log.
    Log { message: String },
    /// Set the run's output (what a fuzzer processor or a caller gets back).
    Output { value: String },
    /// End the run.
    Stop {},
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// How a `finding` step treats a finding that already exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingMode {
    /// Record it, new or not (a new occurrence of an existing one).
    #[default]
    Upsert,
    /// Only a new finding: an existing one is a step error.
    Create,
    /// Only an existing finding: a missing one is a step error.
    Update,
}

impl FindingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            FindingMode::Upsert => "upsert",
            FindingMode::Create => "create",
            FindingMode::Update => "update",
        }
    }

    fn is_upsert(&self) -> bool {
        *self == FindingMode::Upsert
    }
}

/// Most manual steps and extra flows a `finding` step may give.
pub const MAX_FINDING_STEPS: usize = 50;
pub const MAX_FINDING_FLOWS: usize = 100;

fn severity_default() -> Severity {
    Severity::Info
}

fn confidence_default() -> Confidence {
    Confidence::Medium
}

/// Where a bare `regex` extraction looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    All,
    Head,
    Body,
}

impl Workflow {
    /// Parse a definition from JSON and check it.
    pub fn from_json(text: &[u8]) -> Result<Workflow, Error> {
        if text.len() > DEFINITION_MAX {
            return Err(Error::invalid(format!(
                "workflow definition is {} bytes; at most {DEFINITION_MAX}",
                text.len()
            )));
        }
        let wf: Workflow = serde_json::from_slice(text)
            .map_err(|e| Error::invalid(format!("invalid workflow: {e}")))?;
        wf.compile()?;
        Ok(wf)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("a workflow serializes")
    }

    /// Whether any step sends.
    pub fn sends(&self) -> bool {
        self.steps.iter().any(|s| matches!(s.op, Op::Send { .. }))
    }

    /// The `extension/command` pairs its command steps run.
    pub fn commands(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .steps
            .iter()
            .filter_map(|s| match &s.op {
                Op::Command {
                    extension, command, ..
                } => Some(format!("{extension}/{command}")),
                _ => None,
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Whether any step runs a shell command (a person must allow those, and
    /// agents never run them).
    pub fn shells(&self) -> bool {
        self.steps
            .iter()
            .any(|s| matches!(s.op, Op::Shell { .. } | Op::Console { .. }))
    }

    /// The external tools its pipe steps run, sorted (a person must allow
    /// those, and agents never run them).
    pub fn pipes(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .steps
            .iter()
            .filter_map(|s| match &s.op {
                Op::Pipe { tool, .. } => Some(tool.clone()),
                _ => None,
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Whether a run can act outside itself: it sends, or runs extension
    /// commands (which may change state or send). Such a run is an action:
    /// agents need it approved.
    pub fn acts(&self) -> bool {
        self.sends() || !self.commands().is_empty() || !self.tools().is_empty()
    }

    /// The tools its job steps start, sorted.
    pub fn tools(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .steps
            .iter()
            .filter_map(|s| match &s.op {
                Op::Job { tool, .. } => Some(tool.clone()),
                _ => None,
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Check the definition and compile its regexes, templates and codec
    /// steps. Every problem names the step (1-based) it is in.
    pub fn compile(&self) -> Result<Compiled, Error> {
        validate_name("workflow", &self.name)?;
        if self.format != FORMAT {
            return Err(Error::invalid(format!(
                "workflow format {} is not supported; this build reads format {FORMAT}",
                self.format
            )));
        }
        if self.max_sends > MAX_SENDS {
            return Err(Error::invalid(format!(
                "max_sends is {}; at most {MAX_SENDS}",
                self.max_sends
            )));
        }
        if self.steps.is_empty() {
            return Err(Error::invalid("a workflow needs at least one step"));
        }
        if self.steps.len() > MAX_STEPS {
            return Err(Error::invalid(format!(
                "{} steps; at most {MAX_STEPS}",
                self.steps.len()
            )));
        }
        if self.sends() && self.max_sends == 0 {
            return Err(Error::invalid(
                "the workflow has a send step but max_sends is 0",
            ));
        }
        if !self.tools().is_empty() && self.max_sends == 0 {
            return Err(Error::invalid(
                "the workflow has a job step but max_sends is 0 (a job's requests count against it)",
            ));
        }
        for p in self.params.keys() {
            validate_var("parameter", p)?;
            if INPUTS.contains(&p.as_str()) {
                return Err(Error::invalid(format!(
                    "parameter {p:?} clashes with the input variable of that name"
                )));
            }
        }

        if let Some(m) = &self.menu {
            m.check()?;
        }

        let mut ids = BTreeMap::new();
        for (i, s) in self.steps.iter().enumerate() {
            if let Some([x, y]) = s.pos
                && !(x.is_finite() && y.is_finite() && x.abs() <= POS_MAX && y.abs() <= POS_MAX)
            {
                return Err(at(
                    i,
                    Error::invalid(format!("pos must be two numbers within ±{POS_MAX}")),
                ));
            }
            if let Some(id) = &s.id {
                validate_name("step", id).map_err(|e| at(i, e))?;
                if ids.insert(id.clone(), i).is_some() {
                    return Err(at(
                        i,
                        Error::invalid(format!("step id {id:?} is used twice")),
                    ));
                }
            }
        }

        // Every variable a step may set, so references can be checked
        // without following every path.
        let mut known: BTreeSet<String> = INPUTS.iter().map(|s| s.to_string()).collect();
        known.extend(self.params.keys().cloned());
        for (i, s) in self.steps.iter().enumerate() {
            for v in s.op.sets().into_iter().chain(s.op.sets_also()) {
                validate_var("variable", v).map_err(|e| at(i, e))?;
                known.insert(v.to_string());
            }
        }

        // Lower the data-flow connections onto a working copy of the ops: each
        // wire becomes a `{{source_var.path}}` template on the sink's field.
        // An empty list leaves `applied` identical to the original ops.
        let mut applied: Vec<Op> = self.steps.iter().map(|s| s.op.clone()).collect();
        self.lower_connections(&ids, &mut applied)?;

        let jump = |i: usize, id: &Option<String>| -> Result<Option<usize>, Error> {
            match id {
                None => Ok(None),
                Some(id) => ids
                    .get(id)
                    .copied()
                    .map(Some)
                    .ok_or_else(|| at(i, Error::invalid(format!("no step has the id {id:?}")))),
            }
        };

        let mut steps = Vec::with_capacity(self.steps.len());
        for (i, s) in self.steps.iter().enumerate() {
            let when = match &s.when {
                Some(c) => Some(c.compile(&known).map_err(|e| at(i, e))?),
                None => None,
            };
            let next = jump(i, &s.next)?;
            let op = applied[i].compile(&known, &jump, i).map_err(|e| at(i, e))?;
            let mut reads: Vec<String> = Vec::new();
            if let Some(c) = &when {
                c.refs(&mut reads);
            }
            op.reads(&mut reads);
            let mut seen = BTreeSet::new();
            reads.retain(|r| seen.insert(r.clone()));
            let writes =
                s.op.sets()
                    .into_iter()
                    .chain(s.op.sets_also())
                    .map(str::to_string)
                    .collect();
            steps.push(run::CStep {
                index: i,
                label: s.id.clone().unwrap_or_else(|| format!("#{}", i + 1)),
                when,
                next,
                op,
                reads,
                writes,
            });
        }
        let mut policy = self.policy.clone().unwrap_or_default();
        policy.check()?;
        for t in self.tools() {
            if !policy.tools.contains(&t) {
                return Err(Error::invalid(format!(
                    "a job step starts {t}, which the policy does not allow: add it to the policy's tools (\"policy\": {{\"tools\": [\"{t}\"]}})"
                )));
            }
        }
        Ok(Compiled {
            def: self.clone(),
            steps,
            policy,
        })
    }

    /// Lower every [`DataLink`] onto `applied`: type-check each wire and set
    /// the sink field to a `{{source_var.path}}` template. `each.list` wires
    /// are resolved first, so an `each`'s item type is known before another
    /// wire reads it.
    fn lower_connections(
        &self,
        ids: &BTreeMap<String, usize>,
        applied: &mut [Op],
    ) -> Result<(), Error> {
        if self.connections.is_empty() {
            return Ok(());
        }
        if self.connections.len() > MAX_CONNECTIONS {
            return Err(Error::invalid(format!(
                "{} connections; at most {MAX_CONNECTIONS}",
                self.connections.len()
            )));
        }

        // The element type wired into each `each` step, by step index.
        let mut each_item: BTreeMap<usize, PortType> = BTreeMap::new();

        let is_each_list = |link: &DataLink| -> bool {
            ids.get(&link.to.step)
                .and_then(|&ti| applied.get(ti))
                .is_some_and(|op| matches!(op, Op::Each { .. }) && link.to.port == "list")
        };
        // `each.list` sinks first, then every other wire.
        let order: Vec<usize> = (0..self.connections.len())
            .filter(|&i| is_each_list(&self.connections[i]))
            .chain((0..self.connections.len()).filter(|&i| !is_each_list(&self.connections[i])))
            .collect();

        for ci in order {
            let link = &self.connections[ci];
            let fi = *ids.get(&link.from.step).ok_or_else(|| {
                Error::invalid(format!(
                    "a connection starts at unknown step {:?}",
                    link.from.step
                ))
            })?;
            let ti = *ids.get(&link.to.step).ok_or_else(|| {
                Error::invalid(format!(
                    "a connection ends at unknown step {:?}",
                    link.to.step
                ))
            })?;
            if fi == ti {
                return Err(Error::invalid(format!(
                    "a connection joins step {:?} to itself",
                    link.from.step
                )));
            }

            let item = each_item.get(&fi).cloned().unwrap_or(PortType::String);
            let out = ports::output(&applied[fi], &link.from.port, &item).ok_or_else(|| {
                Error::invalid(format!(
                    "step {:?} has no output port {:?}",
                    link.from.step, link.from.port
                ))
            })?;
            let in_ty = ports::inputs(&applied[ti])
                .into_iter()
                .find(|p| p.name == link.to.port)
                .ok_or_else(|| {
                    Error::invalid(format!(
                        "step {:?} has no input port {:?}",
                        link.to.step, link.to.port
                    ))
                })?
                .ty;

            if !out.ty.assignable(&in_ty) {
                if out.ty.is_list_like() && in_ty.is_scalar() {
                    return Err(Error::invalid(format!(
                        "connection from {}.{} ({}) to {}.{} ({}): a list cannot feed a single value — insert an `each` node between them to loop over the items",
                        link.from.step,
                        link.from.port,
                        out.ty.as_str(),
                        link.to.step,
                        link.to.port,
                        in_ty.as_str(),
                    )));
                }
                return Err(Error::invalid(format!(
                    "connection from {}.{} ({}) to {}.{} ({}): the types are not compatible",
                    link.from.step,
                    link.from.port,
                    out.ty.as_str(),
                    link.to.step,
                    link.to.port,
                    in_ty.as_str(),
                )));
            }

            // Record the `each` item type from the list it is wired to.
            if matches!(&applied[ti], Op::Each { .. }) && link.to.port == "list" {
                let elem = out.ty.element().unwrap_or(PortType::Json);
                each_item.insert(ti, elem);
            }

            let template = format!("{{{{{}{}}}}}", out.var, out.path);
            ports::set_input(&mut applied[ti], &link.to.port, template)?;
        }
        Ok(())
    }
}

impl Op {
    /// The variable this step writes, if any.
    pub fn sets(&self) -> Option<&str> {
        match self {
            Op::Set { var, .. } => Some(var),
            Op::Extract { into, .. }
            | Op::Codec { into, .. }
            | Op::Replace { into, .. }
            | Op::Send { into, .. }
            | Op::Command { into, .. }
            | Op::Job { into, .. }
            | Op::Findings { into, .. }
            | Op::Endpoints { into, .. }
            | Op::Shell { into, .. }
            | Op::Pipe { into, .. }
            | Op::Console { into, .. }
            | Op::Javascript { into, .. } => Some(into),
            Op::Each { var, .. } => Some(var),
            Op::Finding { into, .. } => into.as_deref(),
            _ => None,
        }
    }

    /// A second variable this step may write (a command's `error`).
    pub fn sets_also(&self) -> Option<&str> {
        match self {
            Op::Command { error, .. }
            | Op::Job { error, .. }
            | Op::Shell { error, .. }
            | Op::Pipe { error, .. }
            | Op::Console { error, .. }
            | Op::Javascript { error, .. } => error.as_deref(),
            Op::Each { index, .. } => index.as_deref(),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Op::Set { .. } => "set",
            Op::Extract { .. } => "extract",
            Op::Codec { .. } => "codec",
            Op::Replace { .. } => "replace",
            Op::Branch { .. } => "branch",
            Op::Send { .. } => "send",
            Op::Command { .. } => "command",
            Op::Job { .. } => "job",
            Op::Findings { .. } => "findings",
            Op::Endpoints { .. } => "endpoints",
            Op::Finding { .. } => "finding",
            Op::Each { .. } => "each",
            Op::Color { .. } => "color",
            Op::Shell { .. } => "shell",
            Op::Pipe { .. } => "pipe",
            Op::Console { .. } => "console",
            Op::Javascript { .. } => "javascript",
            Op::Log { .. } => "log",
            Op::Output { .. } => "output",
            Op::Stop {} => "stop",
        }
    }

    fn compile(
        &self,
        known: &BTreeSet<String>,
        jump: &Jump<'_>,
        i: usize,
    ) -> Result<run::COp, Error> {
        let t = |s: &str| Template::parse(s, known);
        Ok(match self {
            Op::Set { var, value } => run::COp::Set {
                var: var.clone(),
                value: t(value)?,
            },
            Op::Extract {
                from,
                into,
                header,
                cookie,
                json,
                form,
                meta,
                regex,
                group,
                part,
            } => {
                check_ref(from, known)?;
                let regex = regex.as_deref().map(compile_regex).transpose()?;
                let given = [
                    header.is_some(),
                    cookie.is_some(),
                    json.is_some(),
                    form.is_some(),
                    meta.is_some(),
                ]
                .iter()
                .filter(|b| **b)
                .count();
                if given > 1 {
                    return Err(Error::invalid(
                        "extract takes one of header, cookie, json, form or meta",
                    ));
                }
                if given == 0 && regex.is_none() {
                    return Err(Error::invalid(
                        "extract needs header, cookie, json, form, meta or regex",
                    ));
                }
                if part.is_some() && given > 0 {
                    return Err(Error::invalid(
                        "part applies only to a bare regex extraction",
                    ));
                }
                let loc = if let Some(h) = header {
                    run::Loc::Header(h.clone())
                } else if let Some(c) = cookie {
                    run::Loc::Cookie(c.clone())
                } else if let Some(j) = json {
                    run::Loc::Json(
                        oxytalon_session::json_path(j)
                            .map_err(|e| Error::invalid(format!("bad json path {j:?}: {e}")))?,
                    )
                } else if let Some(f) = form {
                    run::Loc::Form(f.clone())
                } else if let Some(m) = meta {
                    run::Loc::Meta(m.clone())
                } else {
                    run::Loc::Part(part.unwrap_or(Part::All))
                };
                if let (Some(g), Some(re)) = (group, &regex)
                    && *g >= re.captures_len()
                {
                    return Err(Error::invalid(format!(
                        "group {g} does not exist; the regex has {} group(s)",
                        re.captures_len() - 1
                    )));
                }
                if group.is_some() && regex.is_none() {
                    return Err(Error::invalid("group needs a regex"));
                }
                let group = group.unwrap_or(usize::from(regex_has_group(regex.as_ref())));
                run::COp::Extract {
                    from: from.clone(),
                    into: into.clone(),
                    loc,
                    regex,
                    group,
                }
            }
            Op::Codec { input, ops, into } => {
                if ops.is_empty() {
                    return Err(Error::invalid("codec needs at least one op"));
                }
                if ops.len() > 16 {
                    return Err(Error::invalid("codec takes at most 16 ops"));
                }
                run::COp::Codec {
                    input: t(input)?,
                    ops: ops
                        .iter()
                        .map(|o| parse_codec_op(o))
                        .collect::<Result<_, _>>()?,
                    into: into.clone(),
                }
            }
            Op::Replace {
                input,
                regex,
                with,
                into,
            } => run::COp::Replace {
                input: t(input)?,
                regex: compile_regex(regex)?,
                with: t(with)?,
                into: into.clone(),
            },
            Op::Branch {
                cond,
                then,
                otherwise,
            } => {
                if then.is_none() && otherwise.is_none() {
                    return Err(Error::invalid("branch needs then, else or both"));
                }
                run::COp::Branch {
                    cond: cond.compile(known)?,
                    then: jump(i, then)?,
                    otherwise: jump(i, otherwise)?,
                }
            }
            Op::Send {
                request,
                target,
                into,
                update_content_length,
            } => run::COp::Send {
                request: t(request)?,
                target: target.as_deref().map(t).transpose()?,
                into: into.clone(),
                update_content_length: *update_content_length,
            },
            Op::Command {
                extension,
                command,
                params,
                into,
                error,
            } => {
                let ok_ext = (2..=40).contains(&extension.len())
                    && extension
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
                let ok_cmd = (1..=40).contains(&command.len())
                    && command.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_'
                    });
                if !ok_ext || !ok_cmd {
                    return Err(Error::invalid(format!(
                        "command step: {extension:?}/{command:?} is not an extension id and command name"
                    )));
                }
                if error.as_deref() == Some(into.as_str()) {
                    return Err(Error::invalid("command step: into and error must differ"));
                }
                run::COp::Command {
                    extension: extension.clone(),
                    command: command.clone(),
                    params: params.as_deref().map(t).transpose()?,
                    into: into.clone(),
                    error: error.clone(),
                }
            }
            Op::Job {
                tool,
                params,
                into,
                error,
            } => {
                if !JOB_TOOLS.contains(&tool.as_str()) {
                    return Err(Error::invalid(format!(
                        "job step: unknown tool {tool:?}; one of {}",
                        JOB_TOOLS.join(", ")
                    )));
                }
                if error.as_deref() == Some(into.as_str()) {
                    return Err(Error::invalid("job step: into and error must differ"));
                }
                run::COp::Job {
                    tool: tool.clone(),
                    params: params.as_deref().map(t).transpose()?,
                    into: into.clone(),
                    error: error.clone(),
                }
            }
            Op::Findings { params, into } | Op::Endpoints { params, into } => run::COp::Read {
                what: self.name(),
                params: params.as_deref().map(t).transpose()?,
                into: into.clone(),
            },
            Op::Finding {
                check,
                title,
                severity,
                confidence,
                detail,
                evidence,
                flow,
                param,
                mode,
                flows,
                screenshot,
                reproduction,
                steps,
                verified,
                into,
            } => {
                validate_name("check", check)?;
                if title.trim().is_empty() {
                    return Err(Error::invalid("a finding needs a title"));
                }
                for f in [flow, screenshot].into_iter().flatten() {
                    check_ref(f, known)?;
                }
                if steps.len() > MAX_FINDING_STEPS {
                    return Err(Error::invalid(format!(
                        "a finding has at most {MAX_FINDING_STEPS} steps"
                    )));
                }
                run::COp::Finding {
                    check: check.clone(),
                    title: t(title)?,
                    severity: *severity,
                    confidence: *confidence,
                    detail: t(detail)?,
                    evidence: evidence.as_deref().map(t).transpose()?,
                    flow: flow.clone(),
                    param: param.as_deref().map(t).transpose()?,
                    mode: *mode,
                    flows: flows.as_deref().map(t).transpose()?,
                    screenshot: screenshot.clone(),
                    reproduction: reproduction.as_deref().map(t).transpose()?,
                    steps: steps.iter().map(|x| t(x)).collect::<Result<_, _>>()?,
                    verified: verified.as_deref().map(t).transpose()?,
                    into: into.clone(),
                }
            }
            Op::Each {
                items,
                list,
                sep,
                var,
                index,
                done,
            } => {
                let source = match (items, list) {
                    (Some(items), None) => {
                        if items.len() > MAX_ITEMS {
                            return Err(Error::invalid(format!(
                                "each: {} items; at most {MAX_ITEMS}",
                                items.len()
                            )));
                        }
                        run::Items::Fixed(items.iter().map(|i| t(i)).collect::<Result<_, _>>()?)
                    }
                    (None, Some(list)) => {
                        let sep = sep.clone().unwrap_or_else(|| "\n".to_string());
                        if sep.is_empty() {
                            return Err(Error::invalid("each: sep must not be empty"));
                        }
                        run::Items::Split(t(list)?, sep.into_bytes())
                    }
                    _ => return Err(Error::invalid("each takes items or list, not both")),
                };
                if sep.is_some() && items.is_some() {
                    return Err(Error::invalid("each: sep applies to list only"));
                }
                if index.as_deref() == Some(var.as_str()) {
                    return Err(Error::invalid("each: var and index must differ"));
                }
                run::COp::Each {
                    source,
                    var: var.clone(),
                    index: index.clone(),
                    done: jump(i, &Some(done.clone()))?.expect("a given id"),
                }
            }
            Op::Color { color, flow } => {
                let color = check_color(color)?;
                if let Some(f) = flow {
                    check_ref(f, known)?;
                }
                run::COp::Color {
                    color,
                    flow: flow.clone(),
                }
            }
            Op::Pipe {
                tool,
                input,
                into,
                error,
            } => {
                if !is_pipe_id(tool) {
                    return Err(Error::invalid(format!(
                        "pipe step: tool is a saved tool's id (1 to {PIPE_ID_MAX} of a-z, 0-9 and -), not {tool:?}"
                    )));
                }
                if input.is_empty() {
                    return Err(Error::invalid(
                        "pipe step: give an input, such as {{response.body}}",
                    ));
                }
                if error.as_deref() == Some(into.as_str()) {
                    return Err(Error::invalid("pipe step: into and error must differ"));
                }
                run::COp::Pipe {
                    tool: tool.clone(),
                    input: t(input)?,
                    into: into.clone(),
                    error: error.clone(),
                }
            }
            Op::Shell {
                command,
                input,
                into,
                error,
            } => {
                if command.trim().is_empty() {
                    return Err(Error::invalid("shell step: give a command"));
                }
                if command.len() > SHELL_COMMAND_MAX {
                    return Err(Error::invalid(format!(
                        "shell step: the command is {} bytes; at most {SHELL_COMMAND_MAX}",
                        command.len()
                    )));
                }
                if command.contains("{{") {
                    return Err(Error::invalid(
                        "shell step: the command is fixed text; pass values through input",
                    ));
                }
                if command.bytes().any(|b| b == 0) {
                    return Err(Error::invalid("shell step: the command holds a NUL byte"));
                }
                if error.as_deref() == Some(into.as_str()) {
                    return Err(Error::invalid("shell step: into and error must differ"));
                }
                run::COp::Shell {
                    command: command.clone(),
                    input: input.as_deref().map(t).transpose()?,
                    into: into.clone(),
                    error: error.clone(),
                }
            }
            Op::Console {
                command,
                args,
                into,
                error,
            } => {
                if error.as_deref() == Some(into.as_str()) {
                    return Err(Error::invalid("console step: into and error must differ"));
                }
                let has_command = !command.trim().is_empty();
                match args {
                    Some(args) if !args.is_empty() => {
                        // The argv form: spawn the program directly, no shell.
                        // Each element is a template, so a flow value lands as
                        // one argument and cannot inject a command.
                        if has_command {
                            return Err(Error::invalid(
                                "console step: give either a command or args, not both",
                            ));
                        }
                        if args.len() > MAX_CONSOLE_ARGS {
                            return Err(Error::invalid(format!(
                                "console step: {} args; at most {MAX_CONSOLE_ARGS}",
                                args.len()
                            )));
                        }
                        let total: usize = args.iter().map(String::len).sum();
                        if total > SHELL_COMMAND_MAX {
                            return Err(Error::invalid(format!(
                                "console step: the args are {total} bytes; at most {SHELL_COMMAND_MAX}"
                            )));
                        }
                        if args[0].trim().is_empty() {
                            return Err(Error::invalid(
                                "console step: the first arg is the program; it is empty",
                            ));
                        }
                        if args[0].contains("{{") {
                            return Err(Error::invalid(
                                "console step: the program (first arg) is fixed text (no templates)",
                            ));
                        }
                        if args.iter().any(|a| a.bytes().any(|b| b == 0)) {
                            return Err(Error::invalid("console step: an arg holds a NUL byte"));
                        }
                        let templates = args.iter().map(|a| t(a)).collect::<Result<Vec<_>, _>>()?;
                        run::COp::Console {
                            command: String::new(),
                            args: Some(templates),
                            into: into.clone(),
                            error: error.clone(),
                        }
                    }
                    _ => {
                        // The shell form: a fixed command line (no templates),
                        // run through the host's shell.
                        if !has_command {
                            return Err(Error::invalid("console step: give a command or args"));
                        }
                        if command.len() > SHELL_COMMAND_MAX {
                            return Err(Error::invalid(format!(
                                "console step: the command is {} bytes; at most {SHELL_COMMAND_MAX}",
                                command.len()
                            )));
                        }
                        if command.contains("{{") {
                            return Err(Error::invalid(
                                "console step: the command is fixed text (no templates)",
                            ));
                        }
                        if command.bytes().any(|b| b == 0) {
                            return Err(Error::invalid(
                                "console step: the command holds a NUL byte",
                            ));
                        }
                        run::COp::Console {
                            command: command.clone(),
                            args: None,
                            into: into.clone(),
                            error: error.clone(),
                        }
                    }
                }
            }
            Op::Javascript {
                code,
                input,
                into,
                error,
            } => {
                script::check(code).map_err(|e| Error::invalid(format!("javascript step: {e}")))?;
                if error.as_deref() == Some(into.as_str()) {
                    return Err(Error::invalid(
                        "javascript step: into and error must differ",
                    ));
                }
                run::COp::Javascript {
                    code: code.clone(),
                    input: input.as_deref().map(t).transpose()?,
                    into: into.clone(),
                    error: error.clone(),
                }
            }
            Op::Log { message } => run::COp::Log(t(message)?),
            Op::Output { value } => run::COp::Output(t(value)?),
            Op::Stop {} => run::COp::Stop,
        })
    }
}

/// Resolves a step id to its index (step index given for errors).
type Jump<'a> = dyn Fn(usize, &Option<String>) -> Result<Option<usize>, Error> + 'a;

fn regex_has_group(re: Option<&regex::bytes::Regex>) -> bool {
    re.is_some_and(|r| r.captures_len() > 1)
}

/// A checked workflow, ready to run.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub def: Workflow,
    pub(crate) steps: Vec<run::CStep>,
    /// The policy its runs follow (the workflow's, checked, or the
    /// default).
    pub policy: Policy,
}

impl Compiled {
    /// Requests one run may send: `max_sends`, capped by the policy.
    pub fn request_budget(&self) -> u32 {
        self.def.max_sends.min(self.policy.max_requests)
    }
}

fn at(i: usize, e: Error) -> Error {
    Error::invalid(format!("step {}: {}", i + 1, e.message))
}

/// A `color` step's colour, lower case: one of [`COLORS`], `#rrggbb`, or
/// `none` (clears).
pub fn check_color(c: &str) -> Result<String, Error> {
    let c = c.trim().to_ascii_lowercase();
    let hex = c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit());
    if hex || c == "none" || COLORS.contains(&c.as_str()) {
        Ok(c)
    } else {
        Err(Error::invalid(format!(
            "unknown colour {c:?}; one of {}, #rrggbb or none",
            COLORS.join(", ")
        )))
    }
}

/// A workflow, step or check name: 1-64 of `A-Z a-z 0-9 _ -`, not only
/// digits (a string of digits is an id).
pub fn validate_name(what: &str, name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= NAME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && !name.bytes().all(|b| b.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "invalid {what} name {name:?}: use 1-{NAME_MAX} letters, digits, '_' or '-', not only digits"
        )))
    }
}

/// A variable name: like [`validate_name`] but starting with a letter or
/// `_` (`.` is reserved for message parts).
pub fn validate_var(what: &str, name: &str) -> Result<(), Error> {
    validate_name(what, name)?;
    if name.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
        return Err(Error::invalid(format!(
            "invalid {what} name {name:?}: start with a letter or '_'"
        )));
    }
    Ok(())
}

/// A reference to a variable, possibly with a message part
/// (`reply.body`, `reply.header.Location`): its base must be known.
pub(crate) fn check_ref(r: &str, known: &BTreeSet<String>) -> Result<(), Error> {
    let base = r.split('.').next().unwrap_or(r);
    if known.contains(base) {
        Ok(())
    } else {
        Err(Error::invalid(format!(
            "unknown variable {base:?}; known: {}",
            known.iter().cloned().collect::<Vec<_>>().join(", ")
        )))
    }
}

pub(crate) fn compile_regex(src: &str) -> Result<regex::bytes::Regex, Error> {
    if src.len() > REGEX_MAX {
        return Err(Error::invalid(format!(
            "regex is {} bytes; at most {REGEX_MAX}",
            src.len()
        )));
    }
    regex::bytes::RegexBuilder::new(src)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| Error::invalid(format!("bad regex {src:?}: {e}")))
}

/// `"base64 decode"`, `"url encode"`, `"decode base64"`, `"sha256"`.
pub(crate) fn parse_codec_op(s: &str) -> Result<oxytalon_codec::Op, Error> {
    use oxytalon_codec::{Codec, Dir, Op};
    let words: Vec<&str> = s.split_whitespace().collect();
    let (name, dir) = match words.as_slice() {
        [n, "decode"] | ["decode", n] => (*n, Dir::Decode),
        [n, "encode"] | ["encode", n] => (*n, Dir::Encode),
        [n] => (*n, Dir::Encode),
        _ => {
            return Err(Error::invalid(format!(
                "bad codec op {s:?}: use \"NAME decode\", \"NAME encode\" or a hash name"
            )));
        }
    };
    let codec = Codec::parse(name, dir).map_err(|e| Error::invalid(e.message))?;
    Ok(Op { dir, codec })
}
