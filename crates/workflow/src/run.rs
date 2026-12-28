//! The interpreter. It does no I/O: requests go out through [`Host::send`],
//! which the engine implements over the scope-checked connector (and which
//! enforces budgets and records flows), and findings come back in the
//! [`Report`] for the engine to store.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use oxytalon_model::{Confidence, Severity};
use oxytalon_session::cookies::{CookieJar, CookieUrl};
use oxytalon_session::extract::{PathSeg, form_input, json_value, meta_content};
use oxytalon_session::message::Message;
use regex::bytes::Regex;
use serde::Serialize;

use crate::cond::CCond;
use crate::{Compiled, MAX_EXECUTED, Part, Template, VALUE_MAX};

/// Most log lines a run keeps.
pub const MAX_LOG: usize = 200;
/// Longest log line, in bytes.
pub const LOG_LINE_MAX: usize = 2048;
/// Most findings one run may raise.
pub const MAX_FINDINGS: usize = 100;

/// A request a step wants to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendRequest {
    /// The step's label (`#3` or its id).
    pub step: String,
    /// `https://host:port`, as the step rendered it, or the input target.
    pub target: String,
    pub raw: Vec<u8>,
    pub update_content_length: bool,
    pub origins: Origins,
}

/// The hosts whose answers a value was made from, through every step in
/// between, whatever was done to it: cut up, joined, encoded or run through a
/// script. A choice made by a `branch` step leaves no trace here.
pub type Origins = BTreeSet<String>;

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The response: head followed by the decoded body. Empty when the
    /// request got no response (connection error, timeout).
    pub response: Vec<u8>,
    /// The recorded flow, when the host records one.
    pub flow_id: Option<i64>,
    /// Why there is no response, when there is none.
    pub error: Option<String>,
}

/// An extension command a step wants to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRequest {
    pub step: String,
    pub extension: String,
    pub command: String,
    /// JSON text.
    pub params: String,
    /// Sends the workflow has left; a command that may send more is refused.
    pub sends_left: u32,
    /// Of the parameters.
    pub origins: Origins,
}

/// What a command returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandDone {
    /// Its output (JSON text), or the error it reported.
    pub output: Result<String, String>,
    /// Requests it sent, with their recorded flows.
    pub sends: u32,
    pub flow_ids: Vec<i64>,
    /// The hosts it got answers from.
    pub hosts: Vec<String>,
}

/// A tool a `job` step wants to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRequest {
    pub step: String,
    /// One of [`crate::JOB_TOOLS`].
    pub tool: String,
    /// The tool's options, JSON text (an object).
    pub params: String,
    /// Requests the workflow has left; the job is given at most these.
    pub requests_left: u32,
    /// Of the options.
    pub origins: Origins,
}

/// How a job ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobDone {
    /// What it found (JSON text), or why it could not start or failed.
    pub output: Result<String, String>,
    /// The job, when one was started.
    pub job_id: Option<i64>,
    /// Requests it sent.
    pub sent: u32,
}

/// What a `findings` or `endpoints` step asks to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadRequest {
    pub step: String,
    /// `findings` or `endpoints`.
    pub what: String,
    /// The filter, JSON text (an object).
    pub params: String,
}

/// A shell command a step wants to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellRequest {
    pub step: String,
    /// The step's command, as written (fixed text).
    pub command: String,
    /// What goes to its standard input.
    pub input: Vec<u8>,
}

/// A saved external tool a `pipe` step wants to run (see [`Host::pipe`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeRequest {
    pub step: String,
    /// The tool's id in the project.
    pub tool: String,
    /// What the tool is given.
    pub input: Vec<u8>,
    /// The run's input request and its target, for tools whose arguments
    /// name the URL.
    pub request: Option<Vec<u8>>,
    pub target: Option<String>,
}

/// A `console` step's request (see [`Host::console`]).
pub struct ConsoleRequest {
    pub step: String,
    /// The step's command, as written (fixed text). Empty when `args` is set.
    pub command: String,
    /// When set, the program and its arguments are spawned directly with no
    /// shell (argv[0] is the program). Each element is a rendered template, so
    /// a value taken from a flow lands as one whole argument and can never
    /// inject a shell command. Mutually exclusive with `command`.
    pub args: Option<Vec<String>>,
}

/// A flow a `color` step coloured, for the engine to apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ColorMark {
    pub step: String,
    /// The flow, when the step had one to colour (else nothing is coloured).
    pub flow_id: Option<i64>,
    /// One of [`crate::COLORS`], `#rrggbb`, or `none`.
    pub color: String,
}

/// Why a send did not happen at all. Every one of these ends the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    /// Out of scope: nothing was sent.
    OutOfScope(String),
    /// The budget, the kill switch or a cancel stopped it.
    Stopped(String),
    /// Anything else (a request that does not parse, a bad target).
    Failed(String),
    /// The workflow's policy refused this request: nothing was sent, the
    /// step's variable is left unset and the run goes on.
    Refused(String),
}

/// The only way out of a run.
pub trait Host {
    fn send(&mut self, req: SendRequest) -> impl Future<Output = Result<Sent, HostError>> + Send;

    /// Run an extension's command. A host without extensions refuses.
    fn command(
        &mut self,
        req: CommandRequest,
    ) -> impl Future<Output = Result<CommandDone, HostError>> + Send;

    /// Start a tool as a job and wait for it to end. The default refuses:
    /// only the engine's hosts start jobs.
    fn job(&mut self, _req: JobRequest) -> impl Future<Output = Result<JobDone, HostError>> + Send {
        std::future::ready(Err(HostError::Failed(
            "job steps cannot run here (only active workflow runs start jobs)".into(),
        )))
    }

    /// Read stored findings or the endpoint inventory (JSON text). The
    /// default refuses: only the engine's hosts read the project.
    fn read(
        &mut self,
        _req: ReadRequest,
    ) -> impl Future<Output = Result<String, HostError>> + Send {
        std::future::ready(Err(HostError::Failed(
            "findings and endpoints steps cannot run here (only active workflow runs read the project)"
                .into(),
        )))
    }

    /// Run a shell command; `Ok(Err(reason))` when it ran and failed. The
    /// default refuses: only hosts a person allowed shell steps for run them.
    fn shell(
        &mut self,
        _req: ShellRequest,
    ) -> impl Future<Output = Result<Result<Vec<u8>, String>, HostError>> + Send {
        std::future::ready(Err(HostError::Failed(
            "shell steps are not allowed here: a person allows them in the project \
             (oxytalon workflow shell on), and agents never run them"
                .into(),
        )))
    }

    /// Run a saved external tool; `Ok(Err(reason))` when it ran and failed.
    /// The default refuses: only hosts a person allowed pipes for run them.
    fn pipe(
        &mut self,
        _req: PipeRequest,
    ) -> impl Future<Output = Result<Result<Vec<u8>, String>, HostError>> + Send {
        std::future::ready(Err(HostError::Failed(
            "pipe steps are not allowed here: a person allows them in the project \
             (oxytalon pipe allow on), and agents never run them"
                .into(),
        )))
    }

    /// Open a streaming console and return its id. The default refuses: only
    /// hosts a person allowed shell steps for open one, and agents never do.
    fn console(
        &mut self,
        _req: ConsoleRequest,
    ) -> impl Future<Output = Result<u64, HostError>> + Send {
        std::future::ready(Err(HostError::Failed(
            "console steps are not allowed here: a person allows them in the project \
             (oxytalon console allow), and agents never run them"
                .into(),
        )))
    }

    /// Record a finding now (checking its `mode` and keeping its evidence).
    /// The default records nothing and leaves the finding in the report for
    /// the engine to store when the run ends.
    fn finding(
        &mut self,
        _f: RaisedFinding,
    ) -> impl Future<Output = Result<Option<FindingDone>, HostError>> + Send {
        std::future::ready(Ok(None))
    }

    /// Whether the run should stop (cancel, kill switch), checked before
    /// every step.
    fn stopped(&self) -> bool {
        false
    }

    /// Called before every step with the run's state, so a debugger can
    /// pause (by not resolving until told to go on), show the variables
    /// and the trace so far, or stop the run. The default goes on at once.
    fn checkpoint(&mut self, _at: &Checkpoint<'_>) -> impl Future<Output = Control> + Send {
        std::future::ready(Control::Go)
    }
}

/// Whether a run goes on after a [`Host::checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    Go,
    /// End the run as stopped, with the reason.
    Stop(String),
}

/// The state of a run just before a step.
pub struct Checkpoint<'a> {
    /// The step about to run (0-based) and its label.
    pub step: usize,
    pub label: &'a str,
    pub steps_run: u32,
    /// The trace so far (empty unless the run traces).
    pub trace: &'a [TraceStep],
    pub sends: &'a [SendRecord],
    pub findings: usize,
    pub log: &'a [String],
    vars: &'a Vars,
}

impl Checkpoint<'_> {
    /// The variables now, each cut to `max` bytes (lossy text).
    pub fn vars(&self, max: usize) -> BTreeMap<String, VarView> {
        self.vars
            .map
            .iter()
            .map(|(k, v)| (k.clone(), VarView::of(k, Some(&v.bytes), max)))
            .collect()
    }
}

/// Options of a run.
#[derive(Debug, Clone, Copy, Default)]
pub struct RunOptions {
    /// Keep a [`TraceStep`] per executed step in the report.
    pub trace: bool,
}

/// Longest value preview in a trace, in bytes.
pub const TRACE_PREVIEW: usize = 512;

/// A variable's value as a trace or a debugger shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VarView {
    pub name: String,
    /// Lossy text, cut; `None` when the variable is not set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The whole value's length in bytes.
    pub len: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cut: bool,
}

impl VarView {
    fn of(name: &str, v: Option<&[u8]>, max: usize) -> VarView {
        match v {
            None => VarView {
                name: name.to_string(),
                value: None,
                len: 0,
                cut: false,
            },
            Some(b) => {
                let mut s = lossy(&b[..b.len().min(max + 4)]);
                let cut_off = b.len() > max;
                cut(&mut s, max);
                VarView {
                    name: name.to_string(),
                    cut: cut_off,
                    value: Some(s),
                    len: b.len(),
                }
            }
        }
    }
}

/// One executed step, as the trace records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceStep {
    /// 1-based position in the run (a step in a loop appears once per pass).
    pub seq: u32,
    /// The step's index (0-based) and label.
    pub step: usize,
    pub label: String,
    pub op: &'static str,
    /// Its `if` did not hold, so it did nothing.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub skipped: bool,
    /// The step that ran next (0-based); `None` when the run ended here.
    pub next: Option<usize>,
    /// What it read, before it ran.
    pub inputs: Vec<VarView>,
    /// What it wrote, after it ran (unset when it found nothing).
    pub outputs: Vec<VarView>,
    /// The index of its send in the report's `sends`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send: Option<usize>,
    /// Why the run ended at this step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub elapsed_us: u64,
}

/// What a run starts with. Every field is optional; a step that reads a
/// variable that is not set fails the run.
#[derive(Debug, Clone, Default)]
pub struct RunInput {
    /// The input request and response (decoded body), e.g. a flow's.
    pub request: Option<Vec<u8>>,
    pub response: Option<Vec<u8>>,
    /// The input flow, used as a finding's evidence when nothing was sent.
    pub flow_id: Option<i64>,
    /// `https://host:port` of the input request: where `send` goes by
    /// default.
    pub target: Option<String>,
    /// A fuzzer payload or any single value a caller passes.
    pub payload: Option<Vec<u8>>,
    /// Parameters (`--var name=value`); unknown names are refused.
    pub params: BTreeMap<String, String>,
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RunStatus {
    /// The last step ran, or a `stop` step.
    Completed,
    /// The host stopped it (cancel, kill switch, budget).
    Stopped { step: String, reason: String },
    /// A step failed; nothing after it ran.
    Failed { step: String, error: String },
    /// A send was refused as out of scope; nothing was sent.
    OutOfScope { step: String, reason: String },
}

/// A finding a run raised, for the engine to record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RaisedFinding {
    /// The step's `check`; the engine names the finding
    /// `workflow/<workflow>/<check>`.
    pub check: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub detail: String,
    pub evidence: Option<String>,
    pub param: Option<String>,
    /// The flow that shows it.
    pub flow_id: Option<i64>,
    pub step: String,
    /// `upsert`, `create` or `update`.
    pub mode: crate::FindingMode,
    /// More flows that show it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<i64>,
    /// The flow whose response page is drawn and attached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screenshot_flow: Option<i64>,
    /// A proof as JSON, for the engine to check and keep.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reproduction: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
    /// The workflow's own verification outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified: Option<String>,
    /// The finding the host recorded it as, when it records as it goes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded: Option<i64>,
    /// Whether that was a new finding.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub new: bool,
    /// Attachments the host stored with it (screenshots).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<i64>,
}

/// A finding a host recorded while the run went on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingDone {
    pub id: i64,
    pub new: bool,
    pub attachments: Vec<i64>,
    /// The finding as JSON, for the step's `into`.
    pub json: String,
}

/// One send, as the run saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SendRecord {
    pub step: String,
    pub target: String,
    pub flow_id: Option<i64>,
    pub status: Option<u16>,
    pub error: Option<String>,
}

/// The result of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub status: RunStatus,
    pub steps_run: u32,
    pub sends: Vec<SendRecord>,
    pub findings: Vec<RaisedFinding>,
    pub log: Vec<String>,
    /// Flows `color` steps coloured, in order (the engine applies them).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub colors: Vec<ColorMark>,
    /// What an `output` step set last (serialized as text, lossy).
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "lossy_opt")]
    pub output: Option<Vec<u8>>,
    /// The variables at the end, as text (lossy), cut to 256 bytes each.
    pub vars: BTreeMap<String, String>,
    /// Every executed step, when the run was asked to trace.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trace: Vec<TraceStep>,
}

#[derive(Debug, Clone)]
pub(crate) struct CStep {
    pub index: usize,
    pub label: String,
    pub when: Option<CCond>,
    pub next: Option<usize>,
    pub op: COp,
    /// The references the step reads (its condition's and templates'),
    /// for the trace.
    pub reads: Vec<String>,
    /// The variables it may write.
    pub writes: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum Loc {
    Header(String),
    Cookie(String),
    Json(Vec<PathSeg>),
    Form(String),
    Meta(String),
    Part(Part),
}

#[derive(Debug, Clone)]
pub(crate) enum COp {
    Set {
        var: String,
        value: Template,
    },
    Extract {
        from: String,
        into: String,
        loc: Loc,
        regex: Option<Regex>,
        group: usize,
    },
    Codec {
        input: Template,
        ops: Vec<oxytalon_codec::Op>,
        into: String,
    },
    Replace {
        input: Template,
        regex: Regex,
        with: Template,
        into: String,
    },
    Branch {
        cond: CCond,
        then: Option<usize>,
        otherwise: Option<usize>,
    },
    Send {
        request: Template,
        target: Option<Template>,
        into: String,
        update_content_length: bool,
    },
    Command {
        extension: String,
        command: String,
        params: Option<Template>,
        into: String,
        error: Option<String>,
    },
    Job {
        tool: String,
        params: Option<Template>,
        into: String,
        error: Option<String>,
    },
    /// A `findings` or `endpoints` read step.
    Read {
        what: &'static str,
        params: Option<Template>,
        into: String,
    },
    Finding {
        check: String,
        title: Template,
        severity: Severity,
        confidence: Confidence,
        detail: Template,
        evidence: Option<Template>,
        flow: Option<String>,
        param: Option<Template>,
        mode: crate::FindingMode,
        flows: Option<Template>,
        screenshot: Option<String>,
        reproduction: Option<Template>,
        steps: Vec<Template>,
        verified: Option<Template>,
        into: Option<String>,
    },
    Each {
        source: Items,
        var: String,
        index: Option<String>,
        done: usize,
    },
    Color {
        color: String,
        flow: Option<String>,
    },
    Shell {
        command: String,
        input: Option<Template>,
        into: String,
        error: Option<String>,
    },
    Pipe {
        tool: String,
        input: Template,
        into: String,
        error: Option<String>,
    },
    Console {
        command: String,
        args: Option<Vec<Template>>,
        into: String,
        error: Option<String>,
    },
    Javascript {
        code: String,
        input: Option<Template>,
        into: String,
        error: Option<String>,
    },
    Log(Template),
    Output(Template),
    Stop,
}

impl COp {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            COp::Set { .. } => "set",
            COp::Extract { .. } => "extract",
            COp::Codec { .. } => "codec",
            COp::Replace { .. } => "replace",
            COp::Branch { .. } => "branch",
            COp::Send { .. } => "send",
            COp::Command { .. } => "command",
            COp::Job { .. } => "job",
            COp::Read { what, .. } => what,
            COp::Finding { .. } => "finding",
            COp::Each { .. } => "each",
            COp::Color { .. } => "color",
            COp::Shell { .. } => "shell",
            COp::Pipe { .. } => "pipe",
            COp::Console { .. } => "console",
            COp::Javascript { .. } => "javascript",
            COp::Log(_) => "log",
            COp::Output(_) => "output",
            COp::Stop => "stop",
        }
    }

    /// The references the operation reads, in order.
    pub(crate) fn reads(&self, out: &mut Vec<String>) {
        let mut t = |t: &Template| out.extend(t.refs().map(str::to_string));
        match self {
            COp::Set { value, .. } => t(value),
            COp::Extract { from, .. } => out.push(from.clone()),
            COp::Codec { input, .. } => t(input),
            COp::Replace { input, with, .. } => {
                t(input);
                t(with);
            }
            COp::Branch { cond, .. } => cond.refs(out),
            COp::Send {
                request, target, ..
            } => {
                t(request);
                match target {
                    Some(x) => t(x),
                    None => out.push("target".into()),
                }
            }
            COp::Command { params, .. } | COp::Job { params, .. } | COp::Read { params, .. } => {
                if let Some(p) = params {
                    t(p);
                }
            }
            COp::Finding {
                title,
                detail,
                evidence,
                param,
                flow,
                flows,
                screenshot,
                reproduction,
                steps,
                verified,
                ..
            } => {
                t(title);
                t(detail);
                for x in [evidence, param, flows, reproduction, verified]
                    .into_iter()
                    .flatten()
                {
                    t(x);
                }
                for x in steps {
                    t(x);
                }
                for f in [flow, screenshot].into_iter().flatten() {
                    out.push(f.clone());
                }
            }
            COp::Each { source, .. } => match source {
                Items::Fixed(ts) => ts.iter().for_each(t),
                Items::Split(x, _) => t(x),
            },
            COp::Color { flow, .. } => {
                if let Some(f) = flow {
                    out.push(f.clone());
                }
            }
            COp::Shell { input, .. } | COp::Javascript { input, .. } => {
                if let Some(x) = input {
                    t(x);
                }
            }
            COp::Pipe { input, .. } => t(input),
            COp::Console { .. } => {}
            COp::Log(x) | COp::Output(x) => t(x),
            COp::Stop => {}
        }
    }
}

/// Where an `each` step's items come from.
#[derive(Debug, Clone)]
pub(crate) enum Items {
    Fixed(Vec<Template>),
    Split(Template, Vec<u8>),
}

impl Items {
    fn render(&self, get: &dyn Fn(&str) -> Option<Vec<u8>>) -> Result<Vec<Vec<u8>>, String> {
        let out: Vec<Vec<u8>> = match self {
            Items::Fixed(ts) => ts.iter().map(|t| t.render(get)).collect::<Result<_, _>>()?,
            Items::Split(t, sep) => {
                let v = t.render(get)?;
                split(&v, sep)
                    .into_iter()
                    .map(|p| p.strip_suffix(b"\r").unwrap_or(p).to_vec())
                    .filter(|p| !p.is_empty())
                    .collect()
            }
        };
        if out.len() > crate::MAX_ITEMS {
            return Err(format!(
                "the list has {} items; at most {}",
                out.len(),
                crate::MAX_ITEMS
            ));
        }
        Ok(out)
    }
}

fn split<'a>(v: &'a [u8], sep: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + sep.len() <= v.len() {
        if &v[i..i + sep.len()] == sep {
            out.push(&v[start..i]);
            i += sep.len();
            start = i;
        } else {
            i += 1;
        }
    }
    out.push(&v[start..]);
    out
}

#[derive(Debug, Clone)]
struct Value {
    bytes: Vec<u8>,
    flow: Option<i64>,
}

#[derive(Debug, Default)]
struct Vars {
    map: BTreeMap<String, Value>,
    /// Where each came from; not listed: from no host's answer.
    from: BTreeMap<String, Origins>,
}

impl Vars {
    /// Of everything that `refs` name.
    fn origins(&self, refs: &[String]) -> Origins {
        let of = |r: &String| self.from.get(r.split('.').next().unwrap_or(r));
        refs.iter().filter_map(of).flatten().cloned().collect()
    }

    /// The variables a step wrote were made from `origins`.
    fn came_from(&mut self, written: &[String], origins: &Origins) {
        for name in written {
            if origins.is_empty() || !self.map.contains_key(name) {
                self.from.remove(name);
            } else {
                self.from.insert(name.clone(), origins.clone());
            }
        }
    }

    fn set(&mut self, name: &str, bytes: Vec<u8>, flow: Option<i64>) -> Result<(), String> {
        if bytes.len() > VALUE_MAX {
            return Err(format!("{name} would be longer than {VALUE_MAX} bytes"));
        }
        self.map.insert(name.to_string(), Value { bytes, flow });
        Ok(())
    }

    /// A reference: a variable, or a part of the message it holds.
    fn get(&self, r: &str) -> Option<Vec<u8>> {
        let (base, part) = match r.split_once('.') {
            Some((b, p)) => (b, Some(p)),
            None => (r, None),
        };
        let value = self.map.get(base)?;
        let v = &value.bytes;
        let Some(part) = part else {
            return Some(v.clone());
        };
        // The flow a message came from (`reply.flow`), unless the value is
        // JSON with a field of that name.
        if part == "flow" && json_of(v).is_none() {
            return value.flow.map(|f| f.to_string().into_bytes());
        }
        message_part(v, part)
    }

    fn flow(&self, r: &str) -> Option<i64> {
        let base = r.split('.').next().unwrap_or(r);
        self.map.get(base)?.flow
    }
}

/// Flow ids from a template's text: a JSON array of numbers, or numbers
/// separated by white space or commas.
fn flow_ids(text: &str) -> Result<Vec<i64>, String> {
    let text = text.trim();
    let ids: Vec<i64> = if text.starts_with('[') {
        serde_json::from_str::<Vec<i64>>(text)
            .map_err(|e| format!("flows: not a list of flow ids: {e}"))?
    } else {
        text.split(|c: char| c.is_whitespace() || c == ',')
            .filter(|x| !x.is_empty())
            .map(|x| {
                x.parse::<i64>()
                    .map_err(|_| format!("flows: {x:?} is not a flow id"))
            })
            .collect::<Result<_, _>>()?
    };
    if ids.len() > crate::MAX_FINDING_FLOWS {
        return Err(format!("flows: at most {} flows", crate::MAX_FINDING_FLOWS));
    }
    Ok(ids)
}

/// `head`, `body`, `status`, `method`, `target`, `path`, `header.NAME` of a
/// message, or a path into a JSON value (a job step's result).
fn message_part(raw: &[u8], part: &str) -> Option<Vec<u8>> {
    if let Some(v) = json_of(raw) {
        return json_part(&v, part);
    }
    let m = Message::parse(raw);
    match part {
        "head" => Some(m.head().to_vec()),
        "body" => Some(m.body().to_vec()),
        "status" => m.status().map(|s| s.to_string().into_bytes()),
        "method" => {
            if m.is_h2() {
                m.header(":method").map(String::into_bytes)
            } else {
                let l = m.start_line()?;
                let line = &raw[l];
                let end = line.iter().position(|b| *b == b' ')?;
                Some(line[..end].to_vec())
            }
        }
        "target" => m.target_span().map(|r| raw[r].to_vec()),
        "path" => m.target_span().map(|r| {
            oxytalon_session::message::path_of_target(&String::from_utf8_lossy(&raw[r]))
                .into_bytes()
        }),
        _ => {
            let name = part.strip_prefix("header.")?;
            m.header(name).map(String::into_bytes)
        }
    }
}

/// A value that is a JSON object or array (an HTTP message never starts
/// with `{` or `[`).
fn json_of(raw: &[u8]) -> Option<serde_json::Value> {
    let first = raw.iter().find(|b| !b.is_ascii_whitespace())?;
    if *first != b'{' && *first != b'[' {
        return None;
    }
    serde_json::from_slice(raw).ok()
}

/// `a.b.0.c` into a JSON value: a string as it is, a list one item per line
/// (objects in it as JSON text, so `each` walks it), anything else as JSON
/// text. `null` and a missing key are not set.
fn json_part(v: &serde_json::Value, path: &str) -> Option<Vec<u8>> {
    use serde_json::Value as J;
    let mut cur = v;
    for seg in path.split('.') {
        cur = match cur {
            J::Object(m) => m.get(seg)?,
            J::Array(a) => a.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    let text = |x: &J| match x {
        J::String(s) => s.clone(),
        other => other.to_string(),
    };
    match cur {
        J::Null => None,
        J::Array(a) => Some(
            a.iter()
                .filter(|x| !x.is_null())
                .map(|x| text(x).replace(['\r', '\n'], " "))
                .collect::<Vec<_>>()
                .join("\n")
                .into_bytes(),
        ),
        other => Some(text(other).into_bytes()),
    }
}

/// Run a compiled workflow.
pub async fn run<H: Host>(wf: &Compiled, input: RunInput, host: &mut H) -> Report {
    run_with(wf, input, host, RunOptions::default()).await
}

/// [`run`] with options (a trace).
pub async fn run_with<H: Host>(
    wf: &Compiled,
    input: RunInput,
    host: &mut H,
    opts: RunOptions,
) -> Report {
    let mut r = Report {
        status: RunStatus::Completed,
        steps_run: 0,
        sends: Vec::new(),
        findings: Vec::new(),
        log: Vec::new(),
        colors: Vec::new(),
        output: None,
        vars: BTreeMap::new(),
        trace: Vec::new(),
    };
    let mut vars = Vars::default();
    if let Err((step, error)) = seed(wf, input.clone(), &mut vars) {
        r.status = RunStatus::Failed { step, error };
        return r;
    }
    let mut jar = wf.def.cookies.then(CookieJar::default);
    let mut last_sent_flow: Option<i64> = None;
    // The items left of each `each` step that is part way through.
    let mut walks: BTreeMap<usize, (Vec<Vec<u8>>, usize)> = BTreeMap::new();
    let mut walked_from: BTreeMap<usize, Origins> = BTreeMap::new();
    let mut sends = 0u32;
    let mut pc = 0usize;
    while pc < wf.steps.len() {
        let step = &wf.steps[pc];
        if host.stopped() {
            r.status = RunStatus::Stopped {
                step: step.label.clone(),
                reason: "stopped".into(),
            };
            break;
        }
        if r.steps_run >= MAX_EXECUTED {
            r.status = RunStatus::Failed {
                step: step.label.clone(),
                error: format!("ran {MAX_EXECUTED} steps; a branch probably loops"),
            };
            break;
        }
        let control = host
            .checkpoint(&Checkpoint {
                step: step.index,
                label: &step.label,
                steps_run: r.steps_run,
                trace: &r.trace,
                sends: &r.sends,
                findings: r.findings.len(),
                log: &r.log,
                vars: &vars,
            })
            .await;
        if let Control::Stop(reason) = control {
            r.status = RunStatus::Stopped {
                step: step.label.clone(),
                reason,
            };
            break;
        }
        r.steps_run += 1;
        let started = std::time::Instant::now();
        let sends_before = r.sends.len();
        if opts.trace {
            r.trace.push(TraceStep {
                seq: r.steps_run,
                step: step.index,
                label: step.label.clone(),
                op: step.op.name(),
                skipped: false,
                next: None,
                inputs: step
                    .reads
                    .iter()
                    .map(|n| VarView::of(n, vars.get(n).as_deref(), TRACE_PREVIEW))
                    .collect(),
                outputs: Vec::new(),
                send: None,
                error: None,
                elapsed_us: 0,
            });
        }
        let get = |n: &str| vars.get(n);
        if let Some(c) = &step.when
            && !c.eval(&get)
        {
            pc = step.index + 1;
            if let Some(t) = r.trace.last_mut().filter(|_| opts.trace) {
                t.skipped = true;
                t.next = (pc < wf.steps.len()).then_some(pc);
                t.elapsed_us = (started.elapsed().as_micros() as u64).max(1);
            }
            continue;
        }
        let fail = |e: String| RunStatus::Failed {
            step: step.label.clone(),
            error: e,
        };
        // What the step uses, and what it writes: that also tells of the
        // values its condition looked at.
        let mut used = Vec::new();
        step.op.reads(&mut used);
        if let COp::Javascript { .. } = step.op {
            // A script sees every variable.
            used.extend(vars.map.keys().cloned());
        }
        let used = vars.origins(&used);
        let mut made_of = vars.origins(&step.reads);
        made_of.extend(used.iter().cloned());
        let mut goto = step.next;
        match &step.op {
            COp::Set { var, value } => {
                let v = match value.render(&get) {
                    Ok(v) => v,
                    Err(e) => {
                        r.status = fail(e);
                        break;
                    }
                };
                if let Err(e) = vars.set(var, v, None) {
                    r.status = fail(e);
                    break;
                }
            }
            COp::Extract {
                from,
                into,
                loc,
                regex,
                group,
            } => {
                let Some(msg) = vars.get(from) else {
                    r.status = fail(format!("{from} is not set"));
                    break;
                };
                match extract(&msg, loc, regex.as_ref(), *group) {
                    Some(v) => {
                        if let Err(e) = vars.set(into, v, None) {
                            r.status = fail(e);
                            break;
                        }
                    }
                    // Not found: the variable stays unset, so a later
                    // `exists` test can branch on it.
                    None => {
                        vars.map.remove(into);
                    }
                }
            }
            COp::Codec { input, ops, into } => {
                let v = match input.render(&get) {
                    Ok(v) => v,
                    Err(e) => {
                        r.status = fail(e);
                        break;
                    }
                };
                match oxytalon_codec::chain(ops, &v) {
                    Ok(outs) => {
                        let v = outs.into_iter().last().map(|o| o.bytes).unwrap_or(v);
                        if let Err(e) = vars.set(into, v, None) {
                            r.status = fail(e);
                            break;
                        }
                    }
                    Err((i, e)) => {
                        r.status = fail(format!("{}: {}", ops[i], e.message));
                        break;
                    }
                }
            }
            COp::Replace {
                input,
                regex,
                with,
                into,
            } => {
                let (v, w) = match (input.render(&get), with.render(&get)) {
                    (Ok(v), Ok(w)) => (v, w),
                    (Err(e), _) | (_, Err(e)) => {
                        r.status = fail(e);
                        break;
                    }
                };
                let out = regex.replace_all(&v, w.as_slice()).into_owned();
                if let Err(e) = vars.set(into, out, None) {
                    r.status = fail(e);
                    break;
                }
            }
            COp::Branch {
                cond,
                then,
                otherwise,
            } => {
                goto = if cond.eval(&get) { *then } else { *otherwise }.or(goto);
            }
            COp::Send {
                request,
                target,
                into,
                update_content_length,
            } => {
                if sends >= wf.def.max_sends {
                    r.status = fail(format!(
                        "max_sends ({}) reached; raise it in the workflow",
                        wf.def.max_sends
                    ));
                    break;
                }
                let mut raw = match request.render(&get) {
                    Ok(v) => v,
                    Err(e) => {
                        r.status = fail(e);
                        break;
                    }
                };
                let target = match target {
                    Some(t) => match t.render(&get) {
                        Ok(t) => String::from_utf8_lossy(&t).trim().to_string(),
                        Err(e) => {
                            r.status = fail(e);
                            break;
                        }
                    },
                    None => match vars.get("target") {
                        Some(t) => String::from_utf8_lossy(&t).trim().to_string(),
                        None => {
                            r.status = fail(
                                "no target: give the step a target or run the workflow on a flow"
                                    .into(),
                            );
                            break;
                        }
                    },
                };
                sends += 1;
                if let Some(jar) = &jar {
                    raw = with_cookies(jar, raw, &target);
                }
                // What the answer's cookies are scoped to.
                let asked = jar.is_some().then(|| Message::parse(&raw).head().to_vec());
                let req = SendRequest {
                    step: step.label.clone(),
                    target: target.clone(),
                    raw,
                    update_content_length: *update_content_length,
                    origins: used,
                };
                made_of = Origins::from([host_of(&target).0]);
                match host.send(req).await {
                    Ok(sent) => {
                        let answer = Message::parse(&sent.response);
                        let status = answer.status();
                        if let (Some(jar), Some(asked)) = (&mut jar, &asked) {
                            let (host, https) = host_of(&target);
                            let notes = oxytalon_session::learn_cookies(
                                jar,
                                asked,
                                &host,
                                https,
                                answer.head(),
                                now_ms(),
                            );
                            for n in notes {
                                if r.log.len() < MAX_LOG {
                                    r.log.push(format!("{}: {n}", step.label));
                                }
                            }
                        }
                        r.sends.push(SendRecord {
                            step: step.label.clone(),
                            target,
                            flow_id: sent.flow_id,
                            status,
                            error: sent.error.clone(),
                        });
                        if sent.flow_id.is_some() {
                            last_sent_flow = sent.flow_id;
                        }
                        if sent.response.is_empty() {
                            // No response: the variable stays unset.
                            vars.map.remove(into.as_str());
                        } else if let Err(e) = vars.set(into, sent.response, sent.flow_id) {
                            r.status = fail(e);
                            break;
                        }
                    }
                    Err(HostError::Refused(reason)) => {
                        r.log
                            .push(format!("{}: refused by policy: {reason}", step.label));
                        r.sends.push(SendRecord {
                            step: step.label.clone(),
                            target,
                            flow_id: None,
                            status: None,
                            error: Some(format!("refused by policy: {reason}")),
                        });
                        vars.map.remove(into.as_str());
                    }
                    Err(HostError::OutOfScope(reason)) => {
                        r.status = RunStatus::OutOfScope {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(HostError::Stopped(reason)) => {
                        r.status = RunStatus::Stopped {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(HostError::Failed(e)) => {
                        r.status = fail(e);
                        break;
                    }
                }
            }
            COp::Command {
                extension,
                command,
                params,
                into,
                error,
            } => {
                let params = match params {
                    Some(t) => match t.render(&get) {
                        Ok(v) => lossy(&v),
                        Err(e) => {
                            r.status = fail(e);
                            break;
                        }
                    },
                    None => "{}".to_string(),
                };
                let req = CommandRequest {
                    step: step.label.clone(),
                    extension: extension.clone(),
                    command: command.clone(),
                    params,
                    sends_left: wf.def.max_sends.saturating_sub(sends),
                    origins: used,
                };
                match host.command(req).await {
                    Ok(done) => {
                        sends = sends.saturating_add(done.sends);
                        made_of.extend(done.hosts);
                        for id in &done.flow_ids {
                            r.sends.push(SendRecord {
                                step: step.label.clone(),
                                target: format!("ext:{extension} {command}"),
                                flow_id: Some(*id),
                                status: None,
                                error: None,
                            });
                        }
                        if let Some(id) = done.flow_ids.last() {
                            last_sent_flow = Some(*id);
                        }
                        match done.output {
                            Ok(out) => {
                                if let Some(e) = error {
                                    vars.map.remove(e.as_str());
                                }
                                if let Err(e) = vars.set(into, out.into_bytes(), None) {
                                    r.status = fail(e);
                                    break;
                                }
                            }
                            Err(msg) => match error {
                                Some(e) => {
                                    vars.map.remove(into.as_str());
                                    if let Err(e) = vars.set(e, msg.into_bytes(), None) {
                                        r.status = fail(e);
                                        break;
                                    }
                                }
                                None => {
                                    r.status = fail(format!(
                                        "command {extension}/{command} failed: {msg}"
                                    ));
                                    break;
                                }
                            },
                        }
                    }
                    Err(HostError::OutOfScope(reason)) => {
                        r.status = RunStatus::OutOfScope {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(HostError::Stopped(reason)) => {
                        r.status = RunStatus::Stopped {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(HostError::Failed(e) | HostError::Refused(e)) => {
                        r.status = fail(e);
                        break;
                    }
                }
            }
            COp::Job {
                tool,
                params,
                into,
                error,
            } => {
                let params = match params {
                    Some(t) => match t.render(&get) {
                        Ok(v) => lossy(&v),
                        Err(e) => {
                            r.status = fail(e);
                            break;
                        }
                    },
                    None => "{}".to_string(),
                };
                let req = JobRequest {
                    step: step.label.clone(),
                    tool: tool.clone(),
                    params,
                    requests_left: wf.request_budget().saturating_sub(sends),
                    origins: used,
                };
                let outcome = match host.job(req).await {
                    Ok(done) => {
                        sends = sends.saturating_add(done.sent);
                        if let Some(id) = done.job_id
                            && r.log.len() < MAX_LOG
                        {
                            r.log.push(format!(
                                "{}: {tool} job #{id} sent {} request(s)",
                                step.label, done.sent
                            ));
                        }
                        done.output
                    }
                    Err(HostError::Refused(reason)) => Err(format!("refused by policy: {reason}")),
                    Err(HostError::OutOfScope(reason)) => {
                        r.status = RunStatus::OutOfScope {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(HostError::Stopped(reason)) => {
                        r.status = RunStatus::Stopped {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(HostError::Failed(e)) => Err(e),
                };
                match outcome {
                    Ok(out) => {
                        if let Some(e) = error {
                            vars.map.remove(e.as_str());
                        }
                        if let Err(e) = vars.set(into, out.into_bytes(), None) {
                            r.status = fail(e);
                            break;
                        }
                    }
                    Err(msg) => match error {
                        Some(e) => {
                            vars.map.remove(into.as_str());
                            if let Err(e) = vars.set(e, msg.into_bytes(), None) {
                                r.status = fail(e);
                                break;
                            }
                        }
                        None => {
                            r.status = fail(format!("{tool} job: {msg}"));
                            break;
                        }
                    },
                }
            }
            COp::Read { what, params, into } => {
                let params = match params {
                    Some(t) => match t.render(&get) {
                        Ok(v) => lossy(&v),
                        Err(e) => {
                            r.status = fail(e);
                            break;
                        }
                    },
                    None => "{}".to_string(),
                };
                let req = ReadRequest {
                    step: step.label.clone(),
                    what: (*what).to_string(),
                    params,
                };
                match host.read(req).await {
                    Ok(out) => {
                        if let Err(e) = vars.set(into, out.into_bytes(), None) {
                            r.status = fail(e);
                            break;
                        }
                    }
                    Err(HostError::Stopped(reason)) => {
                        r.status = RunStatus::Stopped {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(
                        HostError::Failed(e) | HostError::Refused(e) | HostError::OutOfScope(e),
                    ) => {
                        r.status = fail(format!("{what}: {e}"));
                        break;
                    }
                }
            }
            COp::Finding {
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
                if r.findings.len() >= MAX_FINDINGS {
                    r.status = fail(format!("raised {MAX_FINDINGS} findings; stopping"));
                    break;
                }
                let text = |t: &Template| t.render(&get).map(|v| lossy(&v));
                let opt = |t: &Option<Template>| t.as_ref().map(text).transpose();
                let (title, detail, evidence, param) =
                    match (text(title), text(detail), opt(evidence), opt(param)) {
                        (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
                        (Err(e), ..) | (_, Err(e), ..) | (_, _, Err(e), _) | (.., Err(e)) => {
                            r.status = fail(e);
                            break;
                        }
                    };
                let flow_id = match flow {
                    Some(f) => vars.flow(f),
                    None => last_sent_flow.or(input.flow_id),
                };
                let evidence_of = || -> Result<_, String> {
                    let flows = match flows {
                        Some(t) => flow_ids(&lossy(&t.render(&get)?))?,
                        None => Vec::new(),
                    };
                    let screenshot_flow = match screenshot {
                        Some(v) => Some(vars.flow(v).ok_or_else(|| {
                            format!("screenshot: {v} holds no flow (a sent response or the input)")
                        })?),
                        None => None,
                    };
                    let mut st = Vec::with_capacity(steps.len());
                    for x in steps {
                        st.push(lossy(&x.render(&get)?));
                    }
                    Ok((
                        flows,
                        screenshot_flow,
                        opt(reproduction)?,
                        st,
                        opt(verified)?,
                    ))
                };
                let (flows, screenshot_flow, reproduction, steps, verified) = match evidence_of() {
                    Ok(e) => e,
                    Err(e) => {
                        r.status = fail(e);
                        break;
                    }
                };
                let mut raised = RaisedFinding {
                    check: check.clone(),
                    title,
                    severity: *severity,
                    confidence: *confidence,
                    detail,
                    evidence,
                    param,
                    flow_id,
                    step: step.label.clone(),
                    mode: *mode,
                    flows,
                    screenshot_flow,
                    reproduction,
                    steps,
                    verified,
                    recorded: None,
                    new: false,
                    attachments: Vec::new(),
                };
                match host.finding(raised.clone()).await {
                    Ok(Some(done)) => {
                        raised.recorded = Some(done.id);
                        raised.new = done.new;
                        raised.attachments = done.attachments;
                        if let Some(into) = into
                            && let Err(e) = vars.set(into, done.json.into_bytes(), flow_id)
                        {
                            r.status = fail(e);
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(HostError::Stopped(reason)) => {
                        r.status = RunStatus::Stopped {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(
                        HostError::Failed(e) | HostError::Refused(e) | HostError::OutOfScope(e),
                    ) => {
                        r.status = fail(format!("finding: {e}"));
                        break;
                    }
                }
                r.findings.push(raised);
            }
            COp::Each {
                source,
                var,
                index,
                done,
            } => {
                if let std::collections::btree_map::Entry::Vacant(slot) = walks.entry(step.index) {
                    match source.render(&get) {
                        Ok(items) => {
                            slot.insert((items, 0));
                        }
                        Err(e) => {
                            r.status = fail(e);
                            break;
                        }
                    }
                }
                // The items stay what they were when the list was read.
                let list = walked_from.entry(step.index).or_default();
                list.extend(made_of);
                made_of = list.clone();
                let (items, at) = walks.get_mut(&step.index).expect("inserted above");
                if *at < items.len() {
                    let item = items[*at].clone();
                    let n = *at;
                    *at += 1;
                    let set = vars.set(var, item, None).and_then(|()| match index {
                        Some(ix) => vars.set(ix, n.to_string().into_bytes(), None),
                        None => Ok(()),
                    });
                    if let Err(e) = set {
                        r.status = fail(e);
                        break;
                    }
                    // The loop body: the step this one is wired to, else
                    // the following one.
                    goto = Some(step.next.unwrap_or(step.index + 1));
                } else {
                    walks.remove(&step.index);
                    goto = Some(*done);
                }
            }
            COp::Color { color, flow } => {
                let flow_id = match flow {
                    Some(f) => vars.flow(f),
                    None => input.flow_id.or(last_sent_flow),
                };
                if r.colors.len() < MAX_FINDINGS {
                    r.colors.push(ColorMark {
                        step: step.label.clone(),
                        flow_id,
                        color: color.clone(),
                    });
                }
            }
            COp::Shell {
                command,
                input: stdin,
                into,
                error,
            } => {
                let stdin = match stdin.as_ref().map(|t| t.render(&get)).transpose() {
                    Ok(v) => v.unwrap_or_default(),
                    Err(e) => {
                        r.status = fail(e);
                        break;
                    }
                };
                let req = ShellRequest {
                    step: step.label.clone(),
                    command: command.clone(),
                    input: stdin,
                };
                match host.shell(req).await {
                    Ok(out) => {
                        if let Err(e) = keep_result(&mut vars, into, error.as_deref(), out) {
                            r.status = fail(format!("shell: {e}"));
                            break;
                        }
                    }
                    Err(HostError::Stopped(reason)) => {
                        r.status = RunStatus::Stopped {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(
                        HostError::OutOfScope(e) | HostError::Failed(e) | HostError::Refused(e),
                    ) => {
                        r.status = fail(e);
                        break;
                    }
                }
            }
            COp::Pipe {
                tool,
                input: given,
                into,
                error,
            } => {
                let given = match given.render(&get) {
                    Ok(v) => v,
                    Err(e) => {
                        r.status = fail(e);
                        break;
                    }
                };
                let req = PipeRequest {
                    step: step.label.clone(),
                    tool: tool.clone(),
                    input: given,
                    request: input.request.clone(),
                    target: input.target.clone(),
                };
                match host.pipe(req).await {
                    Ok(out) => {
                        if let Err(e) = keep_result(&mut vars, into, error.as_deref(), out) {
                            r.status = fail(format!("pipe {tool}: {e}"));
                            break;
                        }
                    }
                    Err(HostError::Stopped(reason)) => {
                        r.status = RunStatus::Stopped {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(
                        HostError::OutOfScope(e) | HostError::Failed(e) | HostError::Refused(e),
                    ) => {
                        r.status = fail(e);
                        break;
                    }
                }
            }
            COp::Console {
                command,
                args,
                into,
                error,
            } => {
                let rendered_args = match args {
                    Some(templates) => {
                        let mut out = Vec::with_capacity(templates.len());
                        let mut failed = None;
                        for t in templates {
                            match t.render(&get) {
                                Ok(bytes) => {
                                    out.push(String::from_utf8_lossy(&bytes).into_owned());
                                }
                                Err(e) => {
                                    failed = Some(e);
                                    break;
                                }
                            }
                        }
                        if let Some(e) = failed {
                            r.status = fail(e);
                            break;
                        }
                        Some(out)
                    }
                    None => None,
                };
                let req = ConsoleRequest {
                    step: step.label.clone(),
                    command: command.clone(),
                    args: rendered_args,
                };
                match host.console(req).await {
                    Ok(id) => {
                        let out = Ok(id.to_string().into_bytes());
                        if let Err(e) = keep_result(&mut vars, into, error.as_deref(), out) {
                            r.status = fail(format!("console: {e}"));
                            break;
                        }
                    }
                    Err(HostError::Stopped(reason)) => {
                        r.status = RunStatus::Stopped {
                            step: step.label.clone(),
                            reason,
                        };
                        break;
                    }
                    Err(
                        HostError::OutOfScope(e) | HostError::Failed(e) | HostError::Refused(e),
                    ) => {
                        r.status = fail(e);
                        break;
                    }
                }
            }
            COp::Javascript {
                code,
                input: given,
                into,
                error,
            } => {
                let given = match given.as_ref().map(|t| t.render(&get)).transpose() {
                    Ok(v) => v.map(|v| lossy(&v)),
                    Err(e) => {
                        r.status = fail(e);
                        break;
                    }
                };
                let all: BTreeMap<String, String> = vars
                    .map
                    .iter()
                    .map(|(k, v)| (k.clone(), lossy(&v.bytes)))
                    .collect();
                let out =
                    crate::script::run(code, &all, given.as_deref(), crate::script::SCRIPT_TIME);
                let kept = match out {
                    // `undefined` or `null`: nothing to keep.
                    Ok(None) => {
                        vars.map.remove(into.as_str());
                        if let Some(e) = error {
                            vars.map.remove(e.as_str());
                        }
                        Ok(())
                    }
                    Ok(Some(v)) => keep_result(&mut vars, into, error.as_deref(), Ok(v)),
                    Err(e) => keep_result(&mut vars, into, error.as_deref(), Err(e)),
                };
                if let Err(e) = kept {
                    r.status = fail(format!("javascript: {e}"));
                    break;
                }
            }
            COp::Log(t) => match t.render(&get) {
                Ok(v) => {
                    if r.log.len() < MAX_LOG {
                        let mut s = lossy(&v);
                        cut(&mut s, LOG_LINE_MAX);
                        r.log.push(format!("{}: {s}", step.label));
                    }
                }
                Err(e) => {
                    r.status = fail(e);
                    break;
                }
            },
            COp::Output(t) => match t.render(&get) {
                Ok(v) => r.output = Some(v),
                Err(e) => {
                    r.status = fail(e);
                    break;
                }
            },
            COp::Stop => {
                if opts.trace {
                    finish_trace(&mut r, step, &vars, None, sends_before, started);
                }
                break;
            }
        }
        vars.came_from(&step.writes, &made_of);
        pc = goto.unwrap_or(step.index + 1);
        if opts.trace {
            let next = (pc < wf.steps.len()).then_some(pc);
            finish_trace(&mut r, step, &vars, next, sends_before, started);
        }
    }
    // A step that ended the run without finishing: say why on it.
    if let Some(t) = r.trace.last_mut()
        && t.elapsed_us == 0
    {
        t.elapsed_us = 1;
        t.error = match &r.status {
            RunStatus::Completed => None,
            RunStatus::Stopped { reason: e, .. }
            | RunStatus::Failed { error: e, .. }
            | RunStatus::OutOfScope { reason: e, .. } => Some(e.clone()),
        };
        if let Some(last) = r.sends.len().checked_sub(1)
            && r.sends[last].step == t.label
        {
            t.send = Some(last);
        }
    }
    for (k, v) in &vars.map {
        let mut s = lossy(&v.bytes);
        cut(&mut s, 256);
        r.vars.insert(k.clone(), s);
    }
    r
}

/// Keep a step's result: the value in `into` (and `error` unset), or the
/// reason in `error` (and `into` unset). Without an `error` variable, a
/// failure is returned.
fn keep_result(
    vars: &mut Vars,
    into: &str,
    error: Option<&str>,
    out: Result<Vec<u8>, String>,
) -> Result<(), String> {
    match out {
        Ok(v) => {
            if let Some(e) = error {
                vars.map.remove(e);
            }
            vars.set(into, v, None)
        }
        Err(msg) => match error {
            Some(e) => {
                vars.map.remove(into);
                vars.set(e, msg.into_bytes(), None)
            }
            None => Err(msg),
        },
    }
}

fn finish_trace(
    r: &mut Report,
    step: &CStep,
    vars: &Vars,
    next: Option<usize>,
    sends_before: usize,
    started: std::time::Instant,
) {
    let send = (r.sends.len() > sends_before).then(|| r.sends.len() - 1);
    if let Some(t) = r.trace.last_mut() {
        t.next = next;
        t.outputs = step
            .writes
            .iter()
            .map(|n| VarView::of(n, vars.get(n).as_deref(), TRACE_PREVIEW))
            .collect();
        t.send = send;
        // At least 1, so a finished step tells from one that ended the run.
        t.elapsed_us = (started.elapsed().as_micros() as u64).max(1);
    }
}

/// Set the input variables and parameters.
fn seed(wf: &Compiled, input: RunInput, vars: &mut Vars) -> Result<(), (String, String)> {
    let err = |e: String| ("input".to_string(), e);
    let from: Origins = input.target.iter().map(|t| host_of(t).0).collect();
    if let Some(v) = input.request {
        vars.set("request", v, input.flow_id).map_err(err)?;
        vars.came_from(&["request".into()], &from);
    }
    if let Some(v) = input.response {
        vars.set("response", v, input.flow_id).map_err(err)?;
        vars.came_from(&["response".into()], &from);
    }
    if let Some(v) = input.target {
        vars.set("target", v.into_bytes(), None).map_err(err)?;
    }
    if let Some(v) = input.payload {
        vars.set("payload", v, None).map_err(err)?;
    }
    for name in input.params.keys() {
        if !wf.def.params.contains_key(name) {
            let known: Vec<&str> = wf.def.params.keys().map(String::as_str).collect();
            return Err(err(format!(
                "the workflow has no parameter {name:?}; it has: {}",
                if known.is_empty() {
                    "none".to_string()
                } else {
                    known.join(", ")
                }
            )));
        }
    }
    for (name, default) in &wf.def.params {
        let value = input.params.get(name).or(default.as_ref());
        match value {
            Some(v) => vars.set(name, v.clone().into_bytes(), None).map_err(err)?,
            None => return Err(err(format!("parameter {name:?} has no default; give it"))),
        }
    }
    Ok(())
}

/// What an `extract` step reads from `msg`, outside a run.
pub(crate) fn extract_once(msg: &[u8], op: &crate::Op) -> Option<Vec<u8>> {
    let crate::Op::Extract { from, .. } = op else {
        return None;
    };
    let known = std::collections::BTreeSet::from([from.clone()]);
    let none = |_: usize, _: &Option<String>| Ok(None);
    match op.compile(&known, &none, 0).ok()? {
        COp::Extract {
            loc, regex, group, ..
        } => extract(msg, &loc, regex.as_ref(), group),
        _ => None,
    }
}

fn extract(msg: &[u8], loc: &Loc, regex: Option<&Regex>, group: usize) -> Option<Vec<u8>> {
    let m = Message::parse(msg);
    let base: Vec<u8> = match loc {
        Loc::Header(h) => m.header(h)?.into_bytes(),
        Loc::Cookie(name) => cookie(&m, name)?.into_bytes(),
        Loc::Json(path) => {
            let v: serde_json::Value = serde_json::from_slice(m.body()).ok()?;
            json_value(&v, path)?.into_bytes()
        }
        Loc::Form(n) => form_input(m.body(), n)?.into_bytes(),
        Loc::Meta(n) => meta_content(m.body(), n)?.into_bytes(),
        Loc::Part(Part::All) => msg.to_vec(),
        Loc::Part(Part::Head) => m.head().to_vec(),
        Loc::Part(Part::Body) => m.body().to_vec(),
    };
    match regex {
        None => Some(base),
        Some(re) => {
            let c = re.captures(&base)?;
            Some(c.get(group)?.as_bytes().to_vec())
        }
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// The host of a target URL (lower case, no port, no brackets) and whether
/// it is https: what cookies fall back to when a request names no host.
fn host_of(target: &str) -> (String, bool) {
    let (scheme, rest) = target.split_once("://").unwrap_or(("http", target));
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = rest[..end].rsplit('@').next().unwrap_or_default();
    let host = match auth.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => auth.split(':').next().unwrap_or(auth),
    };
    (
        host.to_ascii_lowercase(),
        scheme.eq_ignore_ascii_case("https"),
    )
}

/// The request with the run's cookies for its URL.
fn with_cookies(jar: &CookieJar, raw: Vec<u8>, target: &str) -> Vec<u8> {
    let (fallback, https) = host_of(target);
    let (host, path) = oxytalon_session::message::request_host_path(&raw, &fallback);
    let url = CookieUrl {
        host: &host,
        path: &path,
        https,
    };
    let cookies: Vec<(String, String)> = jar
        .matching(&url, now_ms())
        .into_iter()
        .map(|c| (c.name.clone(), c.value.clone()))
        .collect();
    if cookies.is_empty() {
        return raw;
    }
    oxytalon_session::inject::set_cookies(&raw, &cookies).bytes
}

/// A cookie: from `Set-Cookie` in a response, else from `Cookie` in a
/// request.
fn cookie(m: &Message<'_>, name: &str) -> Option<String> {
    let raw = m.raw;
    let set = m
        .headers_named("set-cookie")
        .into_iter()
        .rev()
        .find_map(|h| {
            let v = String::from_utf8_lossy(&raw[h.value]).into_owned();
            let pair = v.split(';').next()?.to_string();
            let (n, val) = pair.split_once('=')?;
            (n.trim() == name).then(|| val.trim().to_string())
        });
    set.or_else(|| {
        m.headers_named("cookie").into_iter().find_map(|h| {
            let v = String::from_utf8_lossy(&raw[h.value]).into_owned();
            v.split(';').find_map(|pair| {
                let (n, val) = pair.split_once('=')?;
                (n.trim() == name).then(|| val.trim().to_string())
            })
        })
    })
}

fn lossy_opt<S: serde::Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(b) => s.serialize_some(&lossy(b)),
        None => s.serialize_none(),
    }
}

fn lossy(v: &[u8]) -> String {
    String::from_utf8_lossy(v).into_owned()
}

fn cut(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push('…');
    }
}

/// A host that never sends: every `send` step fails the run.
struct Offline;

impl Host for Offline {
    async fn send(&mut self, _req: SendRequest) -> Result<Sent, HostError> {
        Err(HostError::Failed(
            "this workflow runs without network access (passive workflow, pane or payload processor)".into(),
        ))
    }

    async fn command(&mut self, _req: CommandRequest) -> Result<CommandDone, HostError> {
        Err(HostError::Failed(
            "this workflow runs offline (passive workflow, pane or payload processor): no extension commands"
                .into(),
        ))
    }
}

/// Run a workflow that does not send, synchronously. Every `await` in the
/// interpreter is a host call, which [`Offline`] answers at once, so the
/// future finishes without ever waiting; it is polled with a no-op waker.
pub fn run_offline(wf: &Compiled, input: RunInput) -> Report {
    run_sync(wf, input, &mut Offline)
}

/// Run a workflow synchronously with a host that answers every call at once
/// (an offline host that may run shell commands, say). A host that would
/// wait fails the run.
pub fn run_sync<H: Host>(wf: &Compiled, input: RunInput, host: &mut H) -> Report {
    let mut fut = std::pin::pin!(run(wf, input, host));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(r) => r,
        // Not reachable with `Offline`; fail closed rather than spin.
        std::task::Poll::Pending => Report {
            status: RunStatus::Failed {
                step: String::new(),
                error: "the workflow waited on something an offline run cannot give".into(),
            },
            steps_run: 0,
            sends: Vec::new(),
            findings: Vec::new(),
            log: Vec::new(),
            colors: Vec::new(),
            output: None,
            vars: BTreeMap::new(),
            trace: Vec::new(),
        },
    }
}
