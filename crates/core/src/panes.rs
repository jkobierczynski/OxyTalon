//! Message panes: view tabs of your own on HTTP messages, like Caido's
//! Panes plugin.
//!
//! A pane takes one part of a message (the request or response, its head
//! or its decoded body), runs it through steps (Decoder codecs, a JSON path,
//! a regex group, a header) and optionally a saved workflow run offline,
//! and shows the result as a tab next to Pretty, Raw and Hex. A flow query
//! (`when`) says on which messages the tab appears. Panes are a project
//! setting (`panes.defs`; absent = [`defaults`]), changed by people only
//! (audited `panes.set`), and run in the daemon, so every client shows the
//! same tabs. Running a pane is a read: nothing is sent or stored. A
//! workflow that sends or runs extension commands is refused (it runs
//! offline). Shell steps run only while a person allows them, never for
//! agents. The runner under them ([`run_command`]) also runs the external
//! tools of [`crate::pipes`].

use oxytalon_codec::{Codec, Dir, Op};
use oxytalon_model::{CapturedMessage, Error, HttpVersion, NewFlow, Origin, Scheme};
use oxytalon_store::query::Query;
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Engine;

/// The setting the panes are kept in.
pub const SETTING: &str = "panes.defs";
/// Most panes a project keeps.
pub const MAX_PANES: usize = 50;
/// Most steps a pane has.
pub const MAX_STEPS: usize = 16;
/// Most bytes a pane shows (more is cut, and said so).
pub const MAX_OUTPUT: usize = 1024 * 1024;
/// Most bytes of a message handed to a run (each side).
pub const MAX_INPUT: usize = 16 * 1024 * 1024;
/// Longest `when` query and step argument.
pub const MAX_TEXT: usize = 4096;
/// The setting that allows shell steps (absent: off).
pub const SHELL_SETTING: &str = "panes.shell";
/// How long a shell step may run before it is killed.
pub const SHELL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Most bytes read from a shell step's standard output (more is cut).
pub const MAX_SHELL_OUTPUT: usize = MAX_INPUT;

fn yes() -> bool {
    true
}

/// One pane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaneDef {
    /// Stable id, `[a-z0-9-]`, 1 to 32 characters.
    pub id: String,
    /// The tab's title, 1 to 40 characters.
    pub title: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The part of the message the steps start from.
    pub input: PaneInput,
    /// A flow query: the tab shows only on messages it matches.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub when: String,
    /// Where the tab shows; empty: everywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub show_in: Vec<PaneLocation>,
    #[serde(default)]
    pub steps: Vec<PaneStep>,
    /// A saved workflow run offline on the steps' result (its `payload`;
    /// the request and response are its inputs too). Its `output` is shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
    /// How clients show the result.
    #[serde(default)]
    pub render: PaneRender,
}

impl PaneDef {
    /// Whether a step runs a shell command.
    pub fn uses_shell(&self) -> bool {
        self.steps
            .iter()
            .any(|s| matches!(s, PaneStep::Shell { .. }))
    }
}

/// Whether panes may run shell commands (setting [`SHELL_SETTING`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellSettings {
    #[serde(default)]
    pub enabled: bool,
}

/// What a shell step gave.
#[derive(Debug, Clone, Default)]
pub struct ShellRun {
    pub stdout: Vec<u8>,
    pub notes: Vec<String>,
}

/// The host's shell, about to run `command`.
pub(crate) fn shell_command(command: &str) -> std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut c = std::process::Command::new("cmd");
        c.arg("/C").raw_arg(command);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = std::process::Command::new("/bin/sh");
        c.arg("-c").arg(command);
        c
    }
}

/// Run `command` with the host's shell, `input` on its standard input.
pub fn run_shell(
    command: &str,
    pane: &str,
    input: &[u8],
    timeout: std::time::Duration,
) -> Result<ShellRun, String> {
    let mut cmd = shell_command(command);
    cmd.env("OXYTALON_PANE", pane);
    run_command(cmd, "the shell", input, timeout)
}

/// Run a command (`what` names it in errors), `input` on its standard
/// input. A non-zero exit is an error naming the first line of its standard
/// error; past `timeout` the process is killed. A short-lived child that
/// is always waited for or killed, so std's spawn is enough (as for the
/// Render tab's browser); see `oxytalon_winsec::spawn_detached` for
/// long-lived ones.
pub(crate) fn run_command(
    mut cmd: std::process::Command,
    what: &str,
    input: &[u8],
    timeout: std::time::Duration,
) -> Result<ShellRun, String> {
    use std::io::{Read, Write};
    use std::process::Stdio;
    use std::time::Instant;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: no console window flashes up.
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {what}: {e}"))?;
    let reader = |mut r: Box<dyn Read + Send>, cap: usize| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 64 * 1024];
            let mut cut = false;
            loop {
                match r.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let room = cap.saturating_sub(buf.len());
                        buf.extend_from_slice(&chunk[..n.min(room)]);
                        cut |= n > room;
                    }
                }
            }
            let _ = tx.send((buf, cut));
        });
        rx
    };
    let out = reader(
        Box::new(child.stdout.take().expect("piped")),
        MAX_SHELL_OUTPUT,
    );
    let err = reader(Box::new(child.stderr.take().expect("piped")), 4096);
    if let Some(mut stdin) = child.stdin.take() {
        let input = input.to_vec();
        // A command that does not read its input must not hang the run.
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(e) => return Err(format!("waiting for {what}: {e}")),
        }
    };
    // A process the command left running may hold the pipes open.
    let wait = std::time::Duration::from_secs(1);
    let (stdout, cut) = out.recv_timeout(wait).unwrap_or_default();
    let (stderr, _) = err.recv_timeout(wait).unwrap_or_default();
    let Some(status) = status else {
        return Err(format!("killed after {} s", timeout.as_secs()));
    };
    let first_err = String::from_utf8_lossy(&stderr)
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string();
    if !status.success() {
        return Err(match first_err.as_str() {
            "" => format!("exited with {status}"),
            e => format!("exited with {status}: {e}"),
        });
    }
    let mut notes = Vec::new();
    if cut {
        notes.push(format!("output cut at {MAX_SHELL_OUTPUT} bytes"));
    }
    if !first_err.is_empty() {
        notes.push(format!("stderr: {first_err}"));
    }
    Ok(ShellRun { stdout, notes })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaneInput {
    /// The whole request (head and decoded body).
    Request,
    RequestHead,
    RequestBody,
    Response,
    ResponseHead,
    ResponseBody,
}

impl PaneInput {
    pub const ALL: [PaneInput; 6] = [
        PaneInput::Request,
        PaneInput::RequestHead,
        PaneInput::RequestBody,
        PaneInput::Response,
        PaneInput::ResponseHead,
        PaneInput::ResponseBody,
    ];

    pub fn is_request(self) -> bool {
        matches!(
            self,
            PaneInput::Request | PaneInput::RequestHead | PaneInput::RequestBody
        )
    }

    pub fn name(self) -> &'static str {
        match self {
            PaneInput::Request => "request",
            PaneInput::RequestHead => "request_head",
            PaneInput::RequestBody => "request_body",
            PaneInput::Response => "response",
            PaneInput::ResponseHead => "response_head",
            PaneInput::ResponseBody => "response_body",
        }
    }
}

/// The views a pane's tab can show in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaneLocation {
    History,
    Sitemap,
    Replay,
    Intercept,
    Fuzzer,
}

impl PaneLocation {
    pub const ALL: [PaneLocation; 5] = [
        PaneLocation::History,
        PaneLocation::Sitemap,
        PaneLocation::Replay,
        PaneLocation::Intercept,
        PaneLocation::Fuzzer,
    ];

    pub fn name(self) -> &'static str {
        match self {
            PaneLocation::History => "history",
            PaneLocation::Sitemap => "sitemap",
            PaneLocation::Replay => "replay",
            PaneLocation::Intercept => "intercept",
            PaneLocation::Fuzzer => "fuzzer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaneRender {
    #[default]
    Text,
    /// JSON, re-indented when it parses.
    Json,
    Hex,
}

/// One step. Steps run in order, each on the bytes the one before gave.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PaneStep {
    /// A Decoder codec, decoding (`url`, `base64`, `jwt`, `gzip`, ...).
    Decode { codec: String },
    /// A Decoder codec, encoding (`hex`, `sha256`, ...).
    Encode { codec: String },
    /// The value at a JSON path (`$.data.token`, `items[0].id`).
    JsonPath { path: String },
    /// A capture group (0: the whole match) of the first match.
    Regex {
        pattern: String,
        #[serde(default)]
        group: usize,
    },
    /// A header's value (the first one with that name, any case).
    Header { name: String },
    /// JSON re-indented.
    PrettyJson {},
    /// A command run by the daemon host's shell (`sh -c`, `cmd /C`): the
    /// bytes so far on its standard input, its standard output the result.
    /// Only while a person has switched shell commands on
    /// ([`SHELL_SETTING`]), and never for agents.
    Shell { command: String },
}

impl PaneStep {
    /// A short label, for clients.
    pub fn label(&self) -> String {
        match self {
            PaneStep::Decode { codec } => format!("decode {codec}"),
            PaneStep::Encode { codec } => format!("encode {codec}"),
            PaneStep::JsonPath { path } => format!("JSON path {path}"),
            PaneStep::Regex { pattern, group } => format!("regex {pattern} (group {group})"),
            PaneStep::Header { name } => format!("header {name}"),
            PaneStep::PrettyJson {} => "pretty JSON".into(),
            PaneStep::Shell { command } => format!("shell {command}"),
        }
    }
}

/// The panes a new project starts with (and that apply while none are
/// saved).
pub fn defaults() -> Vec<PaneDef> {
    let pane = |id: &str, title: &str, input, when: &str, steps, render| PaneDef {
        id: id.into(),
        title: title.into(),
        enabled: true,
        input,
        when: when.into(),
        show_in: Vec::new(),
        steps,
        workflow: None,
        render,
    };
    vec![
        pane(
            "bearer-jwt",
            "Bearer JWT",
            PaneInput::RequestHead,
            r#"req.head~"authorization: bearer ey""#,
            vec![
                PaneStep::Regex {
                    pattern: r"(?i)authorization:[ \t]*bearer[ \t]+(ey[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)".into(),
                    group: 1,
                },
                PaneStep::Decode { codec: "jwt".into() },
            ],
            PaneRender::Text,
        ),
        pane(
            "token-jwt",
            "Token JWT",
            PaneInput::ResponseBody,
            r#"resp.body~"access_token""#,
            vec![
                PaneStep::JsonPath {
                    path: "access_token".into(),
                },
                PaneStep::Decode { codec: "jwt".into() },
            ],
            PaneRender::Text,
        ),
        pane(
            "form-decoded",
            "Form (decoded)",
            PaneInput::RequestBody,
            r#"req.head~"application/x-www-form-urlencoded""#,
            vec![PaneStep::Decode { codec: "url".into() }],
            PaneRender::Text,
        ),
        pane(
            "body-base64",
            "Body base64",
            PaneInput::ResponseBody,
            "",
            vec![
                PaneStep::Regex {
                    pattern: r"\A\s*([A-Za-z0-9+/_\-]{24,}={0,2})\s*\z".into(),
                    group: 1,
                },
                PaneStep::Decode {
                    codec: "base64".into(),
                },
            ],
            PaneRender::Text,
        ),
        PaneDef {
            // History's and the other flow views' Pretty does this already.
            show_in: vec![PaneLocation::Replay, PaneLocation::Intercept],
            ..pane(
                "js-beautified",
                "Beautified",
                PaneInput::ResponseBody,
                r#"resp.head~"javascript""#,
                vec![PaneStep::Decode {
                    codec: "js-beautify".into(),
                }],
                PaneRender::Text,
            )
        },
    ]
}

/// A pane checked and ready to run.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub def: PaneDef,
    when: Option<Query>,
    steps: Vec<CStep>,
}

#[derive(Debug, Clone)]
enum CStep {
    Codec(Op),
    Json(Vec<oxytalon_session::extract::PathSeg>),
    Regex(Regex, usize),
    Header(String),
    Pretty,
    Shell(String),
}

fn bad(id: &str, why: impl std::fmt::Display) -> Error {
    Error::invalid(format!("pane {id:?}: {why}"))
}

/// Check one pane (not the workflow's existence: the engine does that).
pub fn compile(def: &PaneDef) -> Result<Compiled, Error> {
    let id = def.id.as_str();
    if id.is_empty()
        || id.len() > 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::invalid(format!(
            "pane id {id:?}: 1 to 32 characters of a-z, 0-9 and -"
        )));
    }
    let title = def.title.trim();
    if title.is_empty() || title.chars().count() > 40 {
        return Err(bad(id, "the title needs 1 to 40 characters"));
    }
    if def.when.len() > MAX_TEXT {
        return Err(bad(id, format!("when is longer than {MAX_TEXT} bytes")));
    }
    let when = match def.when.trim() {
        "" => None,
        q => Some(Query::parse(q).map_err(|e| bad(id, format!("when: {}", e.message)))?),
    };
    if def.steps.len() > MAX_STEPS {
        return Err(bad(id, format!("at most {MAX_STEPS} steps")));
    }
    if def.steps.is_empty() && def.workflow.is_none() {
        return Err(bad(id, "give at least one step or a workflow"));
    }
    if let Some(w) = &def.workflow
        && w.trim().is_empty()
    {
        return Err(bad(id, "the workflow name is empty"));
    }
    let mut steps = Vec::with_capacity(def.steps.len());
    for (i, s) in def.steps.iter().enumerate() {
        let n = i + 1;
        let arg = match s {
            PaneStep::Decode { codec } | PaneStep::Encode { codec } => codec,
            PaneStep::JsonPath { path } => path,
            PaneStep::Regex { pattern, .. } => pattern,
            PaneStep::Header { name } => name,
            PaneStep::PrettyJson {} => "",
            PaneStep::Shell { command } => command,
        };
        if arg.len() > MAX_TEXT {
            return Err(bad(id, format!("step {n}: longer than {MAX_TEXT} bytes")));
        }
        steps.push(match s {
            PaneStep::Decode { codec } | PaneStep::Encode { codec } => {
                let dir = if matches!(s, PaneStep::Decode { .. }) {
                    Dir::Decode
                } else {
                    Dir::Encode
                };
                let codec: Codec =
                    Codec::parse(codec, dir).map_err(|e| bad(id, format!("step {n}: {e}")))?;
                CStep::Codec(Op { dir, codec })
            }
            PaneStep::JsonPath { path } => CStep::Json(
                oxytalon_session::extract::json_path(path)
                    .map_err(|e| bad(id, format!("step {n}: {e}")))?,
            ),
            PaneStep::Regex { pattern, group } => {
                let re = RegexBuilder::new(pattern)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|e| bad(id, format!("step {n}: {e}")))?;
                if *group >= re.captures_len() {
                    return Err(bad(
                        id,
                        format!(
                            "step {n}: the regex has no group {group} (it has {})",
                            re.captures_len() - 1
                        ),
                    ));
                }
                CStep::Regex(re, *group)
            }
            PaneStep::Header { name } => {
                let name = name.trim();
                if name.is_empty() || name.bytes().any(|b| b <= b' ' || b == b':') {
                    return Err(bad(id, format!("step {n}: not a header name")));
                }
                CStep::Header(name.to_ascii_lowercase())
            }
            PaneStep::PrettyJson {} => CStep::Pretty,
            PaneStep::Shell { command } => {
                if command.trim().is_empty() || command.contains('\0') {
                    return Err(bad(id, format!("step {n}: give a shell command")));
                }
                CStep::Shell(command.clone())
            }
        });
    }
    Ok(Compiled {
        def: def.clone(),
        when,
        steps,
    })
}

/// Check a whole list: each pane, unique ids, the limit.
pub fn compile_all(defs: &[PaneDef]) -> Result<Vec<Compiled>, Error> {
    if defs.len() > MAX_PANES {
        return Err(Error::invalid(format!("at most {MAX_PANES} panes")));
    }
    let mut seen = std::collections::BTreeSet::new();
    defs.iter()
        .map(|d| {
            if !seen.insert(d.id.as_str()) {
                return Err(Error::invalid(format!("pane id {:?} is used twice", d.id)));
            }
            compile(d)
        })
        .collect()
}

/// A message's parts as a pane sees them: head and decoded body.
#[derive(Debug, Clone, Default)]
pub struct Side {
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

impl Side {
    pub(crate) fn whole(&self) -> Vec<u8> {
        let mut v = self.head.clone();
        v.extend_from_slice(&self.body);
        v
    }
}

/// What the steps gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Bytes to show.
    Shown(Vec<u8>),
    /// Nothing to show here (no match, no such key or header, empty
    /// input): clients hide the tab.
    Empty(String),
    /// A step failed: clients show the tab with the error.
    Failed(String),
}

impl Compiled {
    pub fn shows_in(&self, at: Option<PaneLocation>) -> bool {
        at.is_none_or(|l| self.def.show_in.is_empty() || self.def.show_in.contains(&l))
    }

    /// The input bytes for this pane.
    pub fn input(&self, req: &Side, resp: Option<&Side>) -> Option<Vec<u8>> {
        let side = if self.def.input.is_request() {
            req
        } else {
            resp?
        };
        Some(match self.def.input {
            PaneInput::Request | PaneInput::Response => side.whole(),
            PaneInput::RequestHead | PaneInput::ResponseHead => side.head.clone(),
            PaneInput::RequestBody | PaneInput::ResponseBody => side.body.clone(),
        })
    }

    /// Whether a step runs a shell command.
    pub fn uses_shell(&self) -> bool {
        self.def.uses_shell()
    }

    /// Run the steps (not the workflow) on `input`; notes collect what the
    /// codecs said. `shell` says whether shell steps may run (`Err`: why
    /// not, and the step fails with it).
    pub fn run_steps(
        &self,
        input: Vec<u8>,
        notes: &mut Vec<String>,
        shell: Result<(), &str>,
    ) -> Outcome {
        if input.is_empty() {
            return Outcome::Empty("the input is empty".into());
        }
        let mut cur = input;
        for (i, (s, d)) in self.steps.iter().zip(&self.def.steps).enumerate() {
            let n = i + 1;
            cur = match s {
                CStep::Codec(op) => match oxytalon_codec::run(*op, &cur) {
                    Ok(o) => {
                        notes.extend(o.notes.into_iter().map(|x| format!("step {n}: {x}")));
                        o.bytes
                    }
                    Err(e) => return Outcome::Failed(format!("step {n} ({}): {e}", d.label())),
                },
                CStep::Json(path) => {
                    let v: Value = match serde_json::from_slice(&cur) {
                        Ok(v) => v,
                        Err(_) => return Outcome::Empty(format!("step {n}: not JSON")),
                    };
                    match oxytalon_session::extract::json_value(&v, path) {
                        Some(s) => s.into_bytes(),
                        None => return Outcome::Empty(format!("step {n}: no value at that path")),
                    }
                }
                CStep::Regex(re, g) => match re.captures(&cur).and_then(|c| c.get(*g)) {
                    Some(m) => m.as_bytes().to_vec(),
                    None => return Outcome::Empty(format!("step {n}: no match")),
                },
                CStep::Header(name) => match header(&cur, name) {
                    Some(v) => v,
                    None => return Outcome::Empty(format!("step {n}: no {name} header")),
                },
                CStep::Pretty => match serde_json::from_slice::<Value>(&cur) {
                    Ok(v) => serde_json::to_vec_pretty(&v).unwrap_or(cur),
                    Err(e) => return Outcome::Failed(format!("step {n} (pretty JSON): {e}")),
                },
                CStep::Shell(command) => {
                    if let Err(why) = shell {
                        return Outcome::Failed(format!("step {n} (shell): {why}"));
                    }
                    match run_shell(command, &self.def.id, &cur, SHELL_TIMEOUT) {
                        Ok(r) => {
                            notes.extend(r.notes.into_iter().map(|x| format!("step {n}: {x}")));
                            r.stdout
                        }
                        Err(e) => return Outcome::Failed(format!("step {n} (shell): {e}")),
                    }
                }
            };
        }
        Outcome::Shown(cur)
    }
}

/// The first value of header `name` (lower case) in a head, HTTP/1.x or a
/// rendered HTTP/2 head.
fn header(head: &[u8], name: &str) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(head);
    text.lines().skip(1).find_map(|l| {
        let (n, v) = l.split_once(':')?;
        (n.trim().eq_ignore_ascii_case(name)).then(|| v.trim().as_bytes().to_vec())
    })
}

/// Head (with its blank line) and the rest.
pub fn split_message(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| i + 2))
        .unwrap_or(raw.len());
    (raw[..end].to_vec(), raw[end..].to_vec())
}

/// A flow made from message bytes, for `when` queries on messages that are
/// not stored (Replay, Intercept). Method, target and host come from the
/// head (`Host` or `:authority`); the scheme is taken as https unless an
/// `http://` absolute target says otherwise.
pub fn flow_of(req_raw: &[u8], resp_raw: Option<&[u8]>) -> NewFlow {
    let (rh, rb) = split_message(req_raw);
    let text = String::from_utf8_lossy(&rh).into_owned();
    let h2 = rh.first() == Some(&b':');
    let pseudo = |n: &str| {
        text.lines().find_map(|l| {
            l.strip_prefix(n)
                .and_then(|r| r.strip_prefix(':'))
                .map(|v| v.trim().to_string())
        })
    };
    let (method, mut target, version) = if h2 {
        (
            pseudo(":method").unwrap_or_default(),
            pseudo(":path").unwrap_or_default(),
            HttpVersion::Http2,
        )
    } else {
        let mut it = text.lines().next().unwrap_or("").split_whitespace();
        let m = it.next().unwrap_or("").to_string();
        let t = it.next().unwrap_or("").to_string();
        let v = if it.next() == Some("HTTP/1.0") {
            HttpVersion::Http10
        } else {
            HttpVersion::Http11
        };
        (m, t, v)
    };
    let mut scheme = Scheme::Https;
    let mut host_port = if h2 {
        pseudo(":authority")
    } else {
        header(&rh, "host").map(|v| String::from_utf8_lossy(&v).into_owned())
    }
    .unwrap_or_default();
    for (prefix, s) in [("http://", Scheme::Http), ("https://", Scheme::Https)] {
        if let Some(rest) = target.strip_prefix(prefix) {
            scheme = s;
            let (hp, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
            host_port = hp.to_string();
            target = if path.is_empty() {
                "/".into()
            } else {
                path.into()
            };
            break;
        }
    }
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => match p.parse() {
            Ok(p) => (h.to_string(), p),
            Err(_) => (host_port.clone(), 0),
        },
        _ => (host_port.clone(), 0),
    };
    let port = if port == 0 {
        if scheme == Scheme::Http { 80 } else { 443 }
    } else {
        port
    };
    let msg = |head: Vec<u8>, body: Vec<u8>| CapturedMessage {
        head,
        body,
        body_truncated: false,
        trailers: Vec::new(),
    };
    let response = resp_raw.map(|r| {
        let (h, b) = split_message(r);
        msg(h, b)
    });
    let status = response.as_ref().and_then(|r| {
        let t = String::from_utf8_lossy(&r.head).into_owned();
        if t.starts_with(':') {
            t.lines()
                .find_map(|l| l.strip_prefix(":status:"))
                .and_then(|s| s.trim().parse().ok())
        } else {
            t.split_whitespace().nth(1).and_then(|s| s.parse().ok())
        }
    });
    NewFlow {
        origin: Origin::Proxy,
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        ip: None,
        http_version: version,
        method,
        target,
        request: msg(rh, rb),
        status,
        response,
        started_ms: 0,
        ttfb_ms: None,
        duration_ms: None,
        tls: None,
        error: None,
        original_request: None,
        original_response: None,
        hooks: Vec::new(),
    }
}

/// The saved panes, as a client reads them.
#[derive(Debug, Clone, Serialize)]
pub struct PanesView {
    pub panes: Vec<PaneDef>,
    /// Nothing is saved: the defaults apply.
    pub is_default: bool,
    pub defaults: Vec<PaneDef>,
    /// Whether shell steps may run (a person switches it).
    pub shell_enabled: bool,
}

/// `RunMessagePanes`: a stored flow, or message bytes.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunPanesReq {
    #[serde(default)]
    pub flow: Option<i64>,
    /// The request as base64 (with `flow` absent).
    #[serde(default)]
    pub request: Option<String>,
    /// The response as base64, when there is one.
    #[serde(default)]
    pub response: Option<String>,
    /// The view asking: panes not shown there are left out.
    #[serde(default)]
    pub location: Option<PaneLocation>,
    /// Only these panes (ids); empty: every enabled one.
    #[serde(default)]
    pub only: Vec<String>,
    /// Panes to run instead of the saved ones (to test a draft; disabled
    /// ones run too).
    #[serde(default)]
    pub panes: Option<Vec<PaneDef>>,
    /// Report panes that have nothing to show as well.
    #[serde(default)]
    pub include_empty: bool,
}

pub(crate) fn b64(s: &str, what: &str) -> Result<Vec<u8>, Error> {
    let out = oxytalon_codec::run(
        Op {
            dir: Dir::Decode,
            codec: Codec::Base64,
        },
        s.as_bytes(),
    )
    .map_err(|e| Error::invalid(format!("{what}: not base64: {e}")))?;
    if out.bytes.len() > MAX_INPUT {
        return Err(Error::invalid(format!(
            "{what} is larger than {MAX_INPUT} bytes"
        )));
    }
    Ok(out.bytes)
}

pub(crate) fn b64_encode(b: &[u8]) -> String {
    oxytalon_codec::text::base64_encode(b, false)
        .into_iter()
        .map(char::from)
        .collect()
}

impl Engine {
    fn stored_panes(&self) -> Result<Option<Vec<PaneDef>>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(None),
            Some(v) => serde_json::from_value(v)
                .map(Some)
                .map_err(|e| Error::internal(format!("{SETTING}: {e}"))),
        }
    }

    /// The panes in effect (the defaults while none are saved).
    pub fn message_panes(&self) -> Result<PanesView, Error> {
        let stored = self.stored_panes()?;
        Ok(PanesView {
            is_default: stored.is_none(),
            panes: stored.unwrap_or_else(defaults),
            defaults: defaults(),
            shell_enabled: self.pane_shell()?.enabled,
        })
    }

    /// Whether panes may run shell commands.
    pub fn pane_shell(&self) -> Result<ShellSettings, Error> {
        match self.store().setting(SHELL_SETTING)? {
            None => Ok(ShellSettings::default()),
            Some(v) => serde_json::from_value(v)
                .map_err(|e| Error::internal(format!("{SHELL_SETTING}: {e}"))),
        }
    }

    /// Switch shell steps on or off. Person-only, audited
    /// `panes.shell.set`. Saved shell panes stay when it is switched off;
    /// their shell steps then fail when run.
    pub fn set_pane_shell(&self, actor: &Origin, enabled: bool) -> Result<PanesView, Error> {
        crate::agent::human_only(actor, "switch shell commands in message panes")?;
        let v = serde_json::to_value(ShellSettings { enabled })
            .map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SHELL_SETTING,
            &v,
            "panes.shell.set",
            &json!({ "enabled": enabled }),
        )?;
        self.message_panes()
    }

    /// Whether `actor` may run shell steps now (`Err`: why not).
    fn shell_gate(&self, actor: &Origin) -> Result<Result<(), &'static str>, Error> {
        Ok(if actor.is_restricted() {
            Err("shell steps are not run for agents or people below the lead")
        } else if !self.pane_shell()?.enabled {
            Err("shell commands are switched off (oxytalon panes shell on)")
        } else {
            Ok(())
        })
    }

    /// Check that a pane's workflow exists and runs offline.
    fn pane_workflow(&self, name: &str) -> Result<oxytalon_workflow::Compiled, Error> {
        let def = self.resolve_workflow(&crate::workflows::WorkflowRunSpec {
            workflow: Some(name.to_string()),
            ..Default::default()
        })?;
        crate::workflows::offline(def, "message pane")
    }

    /// Replace the panes (`None`: back to the defaults). Person-only,
    /// audited `panes.set`.
    pub fn set_message_panes(
        &self,
        actor: &Origin,
        panes: Option<Vec<PaneDef>>,
    ) -> Result<PanesView, Error> {
        crate::agent::human_only(actor, "change the message panes")?;
        match panes {
            None => {
                if self.stored_panes()?.is_some() {
                    self.store().remove_setting(
                        actor,
                        SETTING,
                        "panes.set",
                        &json!({"reset": true}),
                    )?;
                }
            }
            Some(p) => {
                compile_all(&p)?;
                if let Some(d) = p.iter().find(|d| d.uses_shell())
                    && !self.pane_shell()?.enabled
                {
                    return Err(Error::permission_denied(format!(
                        "pane {:?} runs a shell command, and shell commands are switched off; \
                         switch them on first (oxytalon panes shell on)",
                        d.id
                    )));
                }
                for d in &p {
                    if let Some(w) = &d.workflow {
                        self.pane_workflow(w)
                            .map_err(|e| bad(&d.id, format!("workflow {w:?}: {}", e.message)))?;
                    }
                }
                let v = serde_json::to_value(&p).map_err(|e| Error::internal(e.to_string()))?;
                let args = json!({
                    "panes": p.len(),
                    "ids": p.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(),
                });
                self.store()
                    .set_setting(actor, SETTING, &v, "panes.set", &args)?;
            }
        }
        self.message_panes()
    }

    /// The panes for one message. A read: nothing is sent or stored.
    pub fn run_message_panes(&self, actor: &Origin, r: RunPanesReq) -> Result<Value, Error> {
        let shell = self.shell_gate(actor)?;
        let given = r.panes.is_some();
        let defs = match r.panes {
            Some(p) => p,
            None => self.message_panes()?.panes,
        };
        let compiled = compile_all(&defs)?;
        let limits = self.decode_limits();
        let side = |head: Vec<u8>, raw: Vec<u8>, truncated: bool| {
            let d = oxytalon_http::decode_message(&head, &raw, truncated, &limits);
            Side { head, body: d.body }
        };
        // The message, and how `when` is judged on it.
        enum Judge {
            Stored(i64),
            Bytes(Box<NewFlow>),
        }
        let (req, resp, judge) = match (r.flow, &r.request) {
            (Some(_), Some(_)) => {
                return Err(Error::invalid("give a flow or message bytes, not both"));
            }
            (None, None) => return Err(Error::invalid("give a flow or a request")),
            (Some(id), None) => {
                let reader = self.reader();
                let flow = reader.flow(id)?;
                let rq = &flow.request;
                let req = side(
                    rq.head.clone(),
                    reader.body(rq.body_hash.as_deref())?,
                    rq.body_truncated,
                );
                let resp = match &flow.response {
                    Some(m) => Some(side(
                        m.head.clone(),
                        reader.body(m.body_hash.as_deref())?,
                        m.body_truncated,
                    )),
                    None => None,
                };
                (req, resp, Judge::Stored(id))
            }
            (None, Some(rq)) => {
                let rq = b64(rq, "request")?;
                let rs = r
                    .response
                    .as_deref()
                    .map(|s| b64(s, "response"))
                    .transpose()?;
                let view = flow_of(&rq, rs.as_deref());
                let (h, b) = split_message(&rq);
                let req = side(h, b, false);
                let resp = rs.as_deref().map(|x| {
                    let (h, b) = split_message(x);
                    side(h, b, false)
                });
                (req, resp, Judge::Bytes(Box::new(view)))
            }
        };
        let mut out = Vec::new();
        for c in &compiled {
            let d = &c.def;
            if !given && !d.enabled {
                continue;
            }
            if !r.only.is_empty() && !r.only.contains(&d.id) {
                continue;
            }
            if !c.shows_in(r.location) {
                continue;
            }
            let base = json!({
                "id": d.id,
                "title": d.title,
                "side": if d.input.is_request() { "request" } else { "response" },
                "render": d.render,
                "steps": d.steps.iter().map(PaneStep::label).collect::<Vec<_>>(),
                "workflow": d.workflow,
                "shell": d.uses_shell(),
            });
            let mut put = |state: &str, extra: Value| {
                let mut v = base.clone();
                v["state"] = json!(state);
                if let (Some(o), Value::Object(e)) = (v.as_object_mut(), extra) {
                    o.extend(e);
                }
                out.push(v);
            };
            if let Some(q) = &c.when {
                let hit = match &judge {
                    Judge::Stored(id) => self.reader().matches(q, *id)?,
                    Judge::Bytes(f) => q.matches_flow(None, f),
                };
                if !hit {
                    if r.include_empty {
                        put("empty", json!({"reason": "when does not match"}));
                    }
                    continue;
                }
            }
            let Some(input) = c.input(&req, resp.as_ref()) else {
                if r.include_empty {
                    put("empty", json!({"reason": "no response"}));
                }
                continue;
            };
            let mut notes = Vec::new();
            let mut outcome = c.run_steps(input, &mut notes, shell);
            if let (Outcome::Shown(bytes), Some(w)) = (&outcome, &d.workflow) {
                outcome = match self.pane_workflow(w) {
                    Err(e) => Outcome::Failed(format!("workflow {w:?}: {}", e.message)),
                    Ok(wf) => {
                        let rep = oxytalon_workflow::run_offline(
                            &wf,
                            oxytalon_workflow::RunInput {
                                request: Some(req.whole()),
                                response: resp.as_ref().map(Side::whole),
                                flow_id: r.flow,
                                payload: Some(bytes.clone()),
                                ..Default::default()
                            },
                        );
                        match rep.status {
                            oxytalon_workflow::RunStatus::Completed => match rep.output {
                                Some(o) => Outcome::Shown(o),
                                None => Outcome::Empty(format!("workflow {w:?} set no output")),
                            },
                            oxytalon_workflow::RunStatus::Failed { step, error }
                            | oxytalon_workflow::RunStatus::Stopped {
                                step,
                                reason: error,
                            }
                            | oxytalon_workflow::RunStatus::OutOfScope {
                                step,
                                reason: error,
                            } => Outcome::Failed(format!("workflow {w:?} at {step}: {error}")),
                        }
                    }
                };
            }
            match outcome {
                Outcome::Empty(why) => {
                    if r.include_empty {
                        put("empty", json!({"reason": why}));
                    }
                }
                Outcome::Failed(e) => put("error", json!({"error": e, "notes": notes})),
                Outcome::Shown(mut bytes) => {
                    let full = bytes.len();
                    if full > MAX_OUTPUT {
                        bytes.truncate(MAX_OUTPUT);
                        notes.push(format!("cut at {MAX_OUTPUT} of {full} bytes"));
                    }
                    if d.render == PaneRender::Json
                        && let Ok(v) = serde_json::from_slice::<Value>(&bytes)
                        && let Ok(p) = serde_json::to_vec_pretty(&v)
                    {
                        bytes = p;
                    }
                    let mut extra = json!({"length": full, "notes": notes});
                    match std::str::from_utf8(&bytes) {
                        Ok(t) => extra["text"] = json!(t),
                        Err(_) => extra["base64"] = json!(b64_encode(&bytes)),
                    }
                    put("ok", extra);
                }
            }
        }
        Ok(json!({ "flow": r.flow, "panes": out }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn side(raw: &[u8]) -> Side {
        let (head, body) = split_message(raw);
        Side { head, body }
    }

    fn run(def: &PaneDef, req: &[u8], resp: Option<&[u8]>) -> Outcome {
        let c = compile(def).unwrap();
        let resp = resp.map(side);
        let input = c.input(&side(req), resp.as_ref()).unwrap();
        c.run_steps(input, &mut Vec::new(), Ok(()))
    }

    fn pane(id: &str) -> PaneDef {
        defaults().into_iter().find(|p| p.id == id).unwrap()
    }

    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

    #[test]
    fn the_defaults_compile_and_do_what_they_say() {
        compile_all(&defaults()).unwrap();
        let req = format!("GET /me HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer {JWT}\r\n\r\n");
        let Outcome::Shown(o) = run(&pane("bearer-jwt"), req.as_bytes(), None) else {
            panic!()
        };
        assert!(String::from_utf8_lossy(&o).contains("John Doe"));

        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"access_token\":\"{JWT}\"}}"
        );
        let Outcome::Shown(o) = run(
            &pane("token-jwt"),
            b"GET / HTTP/1.1\r\n\r\n",
            Some(resp.as_bytes()),
        ) else {
            panic!()
        };
        assert!(String::from_utf8_lossy(&o).contains("1234567890"));

        let form = b"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na=%3Cb%3E&c=d";
        assert_eq!(
            run(&pane("form-decoded"), form, None),
            Outcome::Shown(b"a=<b>&c=d".to_vec())
        );

        let b = b"HTTP/1.1 200 OK\r\n\r\naGVsbG8gd29ybGQsIHRoaXMgaXMgYmFzZTY0IQ==\n";
        assert_eq!(
            run(&pane("body-base64"), b"GET / HTTP/1.1\r\n\r\n", Some(b)),
            Outcome::Shown(b"hello world, this is base64!".to_vec())
        );
        // An ordinary page is not base64: nothing to show.
        let page = b"HTTP/1.1 200 OK\r\n\r\n<html>hello</html>";
        assert!(matches!(
            run(&pane("body-base64"), b"GET / HTTP/1.1\r\n\r\n", Some(page)),
            Outcome::Empty(_)
        ));
    }

    #[test]
    fn steps_report_empty_and_failed_apart() {
        let mut p = pane("token-jwt");
        let resp = b"HTTP/1.1 200 OK\r\n\r\n{\"access_token\":\"not a jwt\"}";
        assert!(matches!(
            run(&p, b"GET / HTTP/1.1\r\n\r\n", Some(resp)),
            Outcome::Failed(e) if e.contains("step 2")
        ));
        let other = b"HTTP/1.1 200 OK\r\n\r\n{\"x\":1}";
        assert!(matches!(
            run(&p, b"GET / HTTP/1.1\r\n\r\n", Some(other)),
            Outcome::Empty(_)
        ));
        p.steps = vec![
            PaneStep::Header {
                name: "X-Thing".into(),
            },
            PaneStep::Encode {
                codec: "hex".into(),
            },
        ];
        p.input = PaneInput::ResponseHead;
        let r = b"HTTP/1.1 200 OK\r\nx-thing: AB\r\n\r\n";
        assert_eq!(
            run(&p, b"GET / HTTP/1.1\r\n\r\n", Some(r)),
            Outcome::Shown(b"4142".to_vec())
        );
        p.steps = vec![PaneStep::PrettyJson {}];
        p.input = PaneInput::ResponseBody;
        assert_eq!(
            run(&p, b"GET / HTTP/1.1\r\n\r\n", Some(other)),
            Outcome::Shown(b"{\n  \"x\": 1\n}".to_vec())
        );
    }

    #[test]
    fn bad_panes_are_refused_by_name() {
        let mut p = pane("bearer-jwt");
        p.id = "Bad Id".into();
        assert!(compile(&p).unwrap_err().message.contains("pane id"));
        let mut p = pane("bearer-jwt");
        p.steps = vec![PaneStep::Decode {
            codec: "md5".into(),
        }];
        assert!(compile(&p).unwrap_err().message.contains("step 1"));
        p.steps = vec![PaneStep::Regex {
            pattern: "(a)".into(),
            group: 2,
        }];
        assert!(compile(&p).unwrap_err().message.contains("no group 2"));
        p.steps = Vec::new();
        assert!(
            compile(&p)
                .unwrap_err()
                .message
                .contains("at least one step")
        );
        let mut p = pane("bearer-jwt");
        p.when = "nonsense~~~(".into();
        assert!(compile(&p).unwrap_err().message.contains("when"));
        let twice = vec![pane("bearer-jwt"), pane("bearer-jwt")];
        assert!(compile_all(&twice).unwrap_err().message.contains("twice"));
    }

    #[test]
    fn json_is_strict_and_round_trips() {
        let v = serde_json::to_value(defaults()).unwrap();
        let back: Vec<PaneDef> = serde_json::from_value(v).unwrap();
        assert_eq!(back, defaults());
        let bad = json!([{"id": "a", "title": "A", "input": "request", "steps": [{"op": "pretty_json", "x": 1}]}]);
        assert!(serde_json::from_value::<Vec<PaneDef>>(bad).is_err());
        let bad = json!([{"id": "a", "title": "A", "input": "request", "colour": "red"}]);
        assert!(serde_json::from_value::<Vec<PaneDef>>(bad).is_err());
    }

    #[test]
    fn message_bytes_become_a_flow_for_when() {
        let f = flow_of(
            b"POST /api?x=1 HTTP/1.1\r\nHost: Example.com:8443\r\n\r\nbody",
            Some(b"HTTP/1.1 404 Not Found\r\n\r\n"),
        );
        assert_eq!((f.method.as_str(), f.target.as_str()), ("POST", "/api?x=1"));
        assert_eq!((f.host.as_str(), f.port), ("example.com", 8443));
        assert_eq!(f.status, Some(404));
        let q = Query::parse("host:example.com AND status=404 AND method=POST").unwrap();
        assert!(q.matches_flow(None, &f));
        let f = flow_of(
            b":method: GET\r\n:scheme: https\r\n:authority: h2.test\r\n:path: /x\r\n\r\n",
            Some(b":status: 200\r\n\r\n"),
        );
        assert_eq!(
            (f.host.as_str(), f.target.as_str(), f.status),
            ("h2.test", "/x", Some(200))
        );
        let f = flow_of(b"GET http://plain.test/p HTTP/1.1\r\n\r\n", None);
        assert_eq!(
            (f.scheme, f.port, f.target.as_str()),
            (Scheme::Http, 80, "/p")
        );
    }

    #[test]
    fn shell_steps_pipe_through_the_command_only_when_allowed() {
        let def: PaneDef = serde_json::from_value(json!({
            "id": "upper", "title": "Upper", "input": "request_body",
            "steps": [{"op": "shell", "command": if cfg!(windows) { "more" } else { "tr a-z A-Z" }}],
        }))
        .unwrap();
        assert!(def.uses_shell());
        let c = compile(&def).unwrap();
        let out = c.run_steps(b"secret=abc".to_vec(), &mut Vec::new(), Ok(()));
        if cfg!(windows) {
            assert!(matches!(out, Outcome::Shown(ref b) if b.starts_with(b"secret=abc")));
        } else {
            assert_eq!(out, Outcome::Shown(b"SECRET=ABC".to_vec()));
        }
        match c.run_steps(b"x".to_vec(), &mut Vec::new(), Err("switched off")) {
            Outcome::Failed(e) => assert!(e.contains("switched off"), "{e}"),
            o => panic!("{o:?}"),
        }
        let empty = json!({"id": "s", "title": "S", "input": "request",
            "steps": [{"op": "shell", "command": "  "}]});
        assert!(compile(&serde_json::from_value(empty).unwrap()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn shell_failures_and_hangs_are_errors() {
        let e = run_shell("echo nope >&2; exit 3", "p", b"", SHELL_TIMEOUT).unwrap_err();
        assert!(e.contains("nope"), "{e}");
        let start = std::time::Instant::now();
        let e = run_shell("sleep 30", "p", b"", std::time::Duration::from_millis(300)).unwrap_err();
        assert!(e.contains("killed"), "{e}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        // A command that ignores its input still finishes.
        let big = vec![b'a'; 4 * 1024 * 1024];
        let r = run_shell("echo ok", "p", &big, SHELL_TIMEOUT).unwrap();
        assert_eq!(r.stdout, b"ok\n");
        let r = run_shell(
            "printf %s \"$OXYTALON_PANE\"",
            "my-pane",
            b"",
            SHELL_TIMEOUT,
        )
        .unwrap();
        assert_eq!(r.stdout, b"my-pane");
    }
}
