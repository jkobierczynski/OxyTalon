//! The interpreter. It does no I/O: requests go out through [`Host::send`],
//! which the engine implements over the scope-checked connector (and which
//! enforces budgets and records flows), and findings come back in the
//! [`Report`] for the engine to store.

use std::collections::BTreeMap;
use std::future::Future;

use oxytalon_model::{Confidence, Severity};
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
}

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
}

/// What a command returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandDone {
    /// Its output (JSON text), or the error it reported.
    pub output: Result<String, String>,
    /// Requests it sent, with their recorded flows.
    pub sends: u32,
    pub flow_ids: Vec<i64>,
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
}

/// The only way out of a run.
pub trait Host {
    fn send(&mut self, req: SendRequest) -> impl Future<Output = Result<Sent, HostError>> + Send;

    /// Run an extension's command. A host without extensions refuses.
    fn command(
        &mut self,
        req: CommandRequest,
    ) -> impl Future<Output = Result<CommandDone, HostError>> + Send;

    /// Whether the run should stop (cancel, kill switch), checked before
    /// every step.
    fn stopped(&self) -> bool {
        false
    }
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
    /// What an `output` step set last (serialized as text, lossy).
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "lossy_opt")]
    pub output: Option<Vec<u8>>,
    /// The variables at the end, as text (lossy), cut to 256 bytes each.
    pub vars: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub(crate) struct CStep {
    pub index: usize,
    pub label: String,
    pub when: Option<CCond>,
    pub next: Option<usize>,
    pub op: COp,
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
    Finding {
        check: String,
        title: Template,
        severity: Severity,
        confidence: Confidence,
        detail: Template,
        evidence: Option<Template>,
        flow: Option<String>,
        param: Option<Template>,
    },
    Each {
        source: Items,
        var: String,
        index: Option<String>,
        done: usize,
    },
    Log(Template),
    Output(Template),
    Stop,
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
}

impl Vars {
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
        let v = &self.map.get(base)?.bytes;
        let Some(part) = part else {
            return Some(v.clone());
        };
        message_part(v, part)
    }

    fn flow(&self, r: &str) -> Option<i64> {
        let base = r.split('.').next().unwrap_or(r);
        self.map.get(base)?.flow
    }
}

/// `head`, `body`, `status`, `method`, `target`, `path`, `header.NAME`.
fn message_part(raw: &[u8], part: &str) -> Option<Vec<u8>> {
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

/// Run a compiled workflow.
pub async fn run<H: Host>(wf: &Compiled, input: RunInput, host: &mut H) -> Report {
    let mut r = Report {
        status: RunStatus::Completed,
        steps_run: 0,
        sends: Vec::new(),
        findings: Vec::new(),
        log: Vec::new(),
        output: None,
        vars: BTreeMap::new(),
    };
    let mut vars = Vars::default();
    if let Err((step, error)) = seed(wf, input.clone(), &mut vars) {
        r.status = RunStatus::Failed { step, error };
        return r;
    }
    let mut last_sent_flow: Option<i64> = None;
    // The items left of each `each` step that is part way through.
    let mut walks: BTreeMap<usize, (Vec<Vec<u8>>, usize)> = BTreeMap::new();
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
        r.steps_run += 1;
        let get = |n: &str| vars.get(n);
        if let Some(c) = &step.when
            && !c.eval(&get)
        {
            pc = step.index + 1;
            continue;
        }
        let fail = |e: String| RunStatus::Failed {
            step: step.label.clone(),
            error: e,
        };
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
                let raw = match request.render(&get) {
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
                let req = SendRequest {
                    step: step.label.clone(),
                    target: target.clone(),
                    raw,
                    update_content_length: *update_content_length,
                };
                match host.send(req).await {
                    Ok(sent) => {
                        let status = Message::parse(&sent.response).status();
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
                };
                match host.command(req).await {
                    Ok(done) => {
                        sends = sends.saturating_add(done.sends);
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
                    Err(HostError::Failed(e)) => {
                        r.status = fail(e);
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
                r.findings.push(RaisedFinding {
                    check: check.clone(),
                    title,
                    severity: *severity,
                    confidence: *confidence,
                    detail,
                    evidence,
                    param,
                    flow_id,
                    step: step.label.clone(),
                });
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
                    goto = Some(step.index + 1);
                } else {
                    walks.remove(&step.index);
                    goto = Some(*done);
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
            COp::Stop => break,
        }
        pc = goto.unwrap_or(step.index + 1);
    }
    for (k, v) in &vars.map {
        let mut s = lossy(&v.bytes);
        cut(&mut s, 256);
        r.vars.insert(k.clone(), s);
    }
    r
}

/// Set the input variables and parameters.
fn seed(wf: &Compiled, input: RunInput, vars: &mut Vars) -> Result<(), (String, String)> {
    let err = |e: String| ("input".to_string(), e);
    if let Some(v) = input.request {
        vars.set("request", v, input.flow_id).map_err(err)?;
    }
    if let Some(v) = input.response {
        vars.set("response", v, input.flow_id).map_err(err)?;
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
            "this workflow runs without network access (passive hook or payload processor)".into(),
        ))
    }

    async fn command(&mut self, _req: CommandRequest) -> Result<CommandDone, HostError> {
        Err(HostError::Failed(
            "this workflow runs offline (passive hook or payload processor): no extension commands"
                .into(),
        ))
    }
}

/// Run a workflow that does not send, synchronously. Every `await` in the
/// interpreter is a `send`, which [`Offline`] answers at once, so the future
/// finishes without ever waiting; it is polled with a no-op waker.
pub fn run_offline(wf: &Compiled, input: RunInput) -> Report {
    let mut host = Offline;
    let mut fut = std::pin::pin!(run(wf, input, &mut host));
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
            output: None,
            vars: BTreeMap::new(),
        },
    }
}
