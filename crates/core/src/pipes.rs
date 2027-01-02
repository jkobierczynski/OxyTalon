//! Pipes: a message, or a selection of it, through an external command-line
//! tool and back (like Burp's Piper extension).
//!
//! A [`PipeTool`] is a program with its arguments, or a shell command,
//! saved under a name in the project (setting `pipes.tools`). Running one
//! gives the tool the input on its standard input, or as a temporary file
//! where an argument says `{file}`, and what it writes to standard output is
//! the result. For a whole message the tool gets the part it asks for (the
//! decoded body by default) and the message comes back rebuilt around the
//! result, with its `Content-Length` right.
//!
//! The daemon runs the tools, on its own host, with the runner the message
//! panes' shell steps use ([`crate::panes::run_command`]). Pipes are off
//! until a person switches them on (setting `pipes.enabled`), only people
//! change the tools, and **agents never run one**. Workflows name a tool in
//! a `pipe` step.
//!
//! Text from traffic never becomes part of a command: `{file}` and `{url}`
//! are filled only in the arguments of a program that is started directly,
//! each staying one argument, and a tool with a shell command takes none.

use std::path::{Path, PathBuf};
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_proxy::pipeline::set_content_length;
use oxytalon_store::moving::wipe;
use oxytalon_workflow::{HostError, PIPE_ID_MAX, PipeRequest, is_pipe_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::Engine;
use crate::panes::{MAX_INPUT, MAX_SHELL_OUTPUT, ShellRun, ShellSettings};
use crate::panes::{b64, b64_encode, flow_of, run_command, shell_command, split_message};

/// The setting the tools are kept in (absent: none).
pub const SETTING: &str = "pipes.tools";
/// The setting that allows running them (absent: off).
pub const ENABLED_SETTING: &str = "pipes.enabled";
/// Most tools a project keeps.
pub const MAX_TOOLS: usize = 100;
/// Most arguments of a tool, its program included.
pub const MAX_ARGS: usize = 64;
/// Longest argument, and longest shell command.
pub const MAX_ARG: usize = 4096;
/// How long a tool may run, unless it says otherwise, and at most.
pub const DEFAULT_TIMEOUT_S: u32 = 10;
pub const MAX_TIMEOUT_S: u32 = 120;

fn yes() -> bool {
    true
}

fn default_timeout() -> u32 {
    DEFAULT_TIMEOUT_S
}

/// The part of a whole message a tool gets, and its result replaces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipePart {
    /// The body, decoded.
    #[default]
    Body,
    Head,
    /// Head and decoded body.
    Message,
}

/// An external tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipeTool {
    /// Stable id, `[a-z0-9-]`, 1 to 32 characters.
    pub id: String,
    /// The menu entry, 1 to 40 characters.
    pub title: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The program and its arguments, started directly (no shell). `{file}`
    /// in an argument is the path of a temporary file holding the input,
    /// `{url}` the message's URL.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Instead of `args`: a command for the host's shell (pipelines,
    /// redirections), as written. The input is on its standard input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// What of a whole message the tool gets. A selection is always given
    /// as it is.
    #[serde(default)]
    pub part: PipePart,
    #[serde(default = "default_timeout")]
    pub timeout_s: u32,
}

impl PipeTool {
    /// Check the definition; the error names the tool.
    pub fn check(&self) -> Result<(), Error> {
        let bad = |why: String| Err(Error::invalid(format!("tool {:?}: {why}", self.id)));
        if !is_pipe_id(&self.id) {
            return bad(format!(
                "the id takes 1 to {PIPE_ID_MAX} characters of a-z, 0-9 and -"
            ));
        }
        let title = self.title.trim();
        if title.is_empty() || title.chars().count() > 40 || title.chars().any(char::is_control) {
            return bad("the title takes 1 to 40 characters".into());
        }
        if !(1..=MAX_TIMEOUT_S).contains(&self.timeout_s) {
            return bad(format!("timeout_s is 1 to {MAX_TIMEOUT_S}"));
        }
        match (&self.command, self.args.split_first()) {
            (Some(_), Some(_)) => bad("give args or command, not both".into()),
            (None, None) => bad("give the program and its arguments (args), or a command".into()),
            (Some(c), None) => {
                if c.trim().is_empty() || c.len() > MAX_ARG || c.contains('\0') {
                    return bad(format!("the command takes 1 to {MAX_ARG} bytes"));
                }
                if ["{file}", "{url}"].iter().any(|p| c.contains(p)) {
                    return bad(
                        "{file} and {url} work only in args: in a shell command, text from \
                         traffic could run as a command"
                            .into(),
                    );
                }
                Ok(())
            }
            (None, Some((program, _))) => {
                if self.args.len() > MAX_ARGS {
                    return bad(format!("at most {MAX_ARGS} arguments"));
                }
                if self
                    .args
                    .iter()
                    .any(|a| a.len() > MAX_ARG || a.contains('\0'))
                {
                    return bad(format!("an argument takes at most {MAX_ARG} bytes"));
                }
                if program.trim().is_empty() || program.contains(['{', '}']) {
                    return bad("the first of args is the program, by name or full path".into());
                }
                // A relative path would depend on where the daemon started.
                if program.contains(['/', '\\']) && !Path::new(program).is_absolute() {
                    return bad(format!(
                        "{program:?} is a relative path; give the program's name or its full path"
                    ));
                }
                Ok(())
            }
        }
    }

    fn uses(&self, placeholder: &str) -> bool {
        self.args.iter().skip(1).any(|a| a.contains(placeholder))
    }

    /// The tool as one line, for people.
    pub fn describe(&self) -> String {
        match &self.command {
            Some(c) => format!("shell: {c}"),
            None => self
                .args
                .iter()
                .map(|a| {
                    if a.is_empty() || a.contains(char::is_whitespace) {
                        format!("{a:?}")
                    } else {
                        a.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
        }
    }

    /// Run the tool on `input`. Files it needs go to `dir`.
    fn run(&self, input: &[u8], url: Option<&str>, dir: &Path) -> Result<ShellRun, String> {
        let timeout = Duration::from_secs(u64::from(self.timeout_s));
        let mut file = None;
        let (mut cmd, what) = match (&self.command, self.args.split_first()) {
            (Some(c), _) => (shell_command(c), "the shell".to_string()),
            (None, Some((program, rest))) => {
                if self.uses("{file}") {
                    file = Some(TempInput::write(dir, input)?);
                }
                let url = match url {
                    _ if !self.uses("{url}") => "",
                    Some(u) if is_web_url(u) => u,
                    Some(_) => return Err("the message's URL is not an http(s) one".into()),
                    None => return Err("{url}: the message's URL is not known here".into()),
                };
                let path = file.as_ref().map(|f| f.0.as_os_str());
                let mut c = std::process::Command::new(program);
                for a in rest {
                    c.arg(fill(a, path, url));
                }
                (c, program.clone())
            }
            (None, None) => return Err("the tool has no program".into()),
        };
        cmd.env("OXYTALON_PIPE", &self.id);
        // With the input in a file, standard input is empty.
        let stdin = if file.is_some() { &[][..] } else { input };
        let mut run = run_command(cmd, &what, stdin, timeout)?;
        // Most tools end their output with a newline of their own, which
        // would end up inside the message.
        if !input.ends_with(b"\n") && run.stdout.ends_with(b"\n") {
            run.stdout.pop();
            if run.stdout.ends_with(b"\r") {
                run.stdout.pop();
            }
        }
        Ok(run)
    }
}

fn is_web_url(u: &str) -> bool {
    (u.starts_with("http://") || u.starts_with("https://")) && !u.contains(char::is_control)
}

/// An argument with its placeholders filled, in one pass: a URL holding
/// `{file}` stays as it is.
fn fill(arg: &str, file: Option<&std::ffi::OsStr>, url: &str) -> std::ffi::OsString {
    let mut out = std::ffi::OsString::new();
    let mut rest = arg;
    while let Some(at) = rest.find('{') {
        let (before, from) = rest.split_at(at);
        out.push(before);
        if let Some(r) = from.strip_prefix("{file}") {
            out.push(file.unwrap_or_default());
            rest = r;
        } else if let Some(r) = from.strip_prefix("{url}") {
            out.push(url);
            rest = r;
        } else {
            out.push("{");
            rest = &from[1..];
        }
    }
    out.push(rest);
    out
}

/// The input as a file only the owner reads, removed when dropped.
struct TempInput(PathBuf);

const INPUT: &str = "pipe-";

/// Wipe the inputs that a daemon which was killed left behind.
pub(crate) fn tidy(project: &Path) {
    for f in std::fs::read_dir(project.join("run"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = f.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(INPUT)
            && name.ends_with(".tmp")
            && let Err(e) = wipe(&f.path())
        {
            tracing::warn!("an external tool's input was left: {e}");
        }
    }
}

impl TempInput {
    fn write(dir: &Path, input: &[u8]) -> Result<Self, String> {
        use std::io::Write;
        let name: [u8; 8] = rand::random();
        let path = dir.join(format!("{INPUT}{:016x}.tmp", u64::from_be_bytes(name)));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&path)
            .map_err(|e| format!("cannot write the input file: {e}"))?;
        // Removed also when the write fails.
        let this = Self(path);
        f.write_all(input)
            .map_err(|e| format!("cannot write the input file: {e}"))?;
        Ok(this)
    }
}

impl Drop for TempInput {
    fn drop(&mut self) {
        // A tool may have made it read-only, or have it open still.
        if wipe(&self.0).is_err() {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

/// The tools and the switch, for clients.
#[derive(Debug, Clone, Serialize)]
pub struct PipesView {
    /// Whether tools may run now (`pipes.enabled`).
    pub allowed: bool,
    pub tools: Vec<PipeTool>,
}

/// `RunPipe`. One of `data`, `message` and `flow` is the input.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunPipeReq {
    #[serde(default)]
    pub tool: String,
    /// A definition to try, not saved, instead of `tool`.
    #[serde(default)]
    pub draft: Option<PipeTool>,
    /// Bytes given as they are, base64: a selection.
    #[serde(default)]
    pub data: Option<String>,
    /// A whole message, base64: the tool gets its part of it, and the
    /// message comes back rebuilt.
    #[serde(default)]
    pub message: Option<String>,
    /// With `message`: its body is decoded already, whatever its head says
    /// (a held message shown decoded), so its codings stay in the head.
    #[serde(default)]
    pub decoded: bool,
    /// A stored flow: the tool gets its part of one side.
    #[serde(default)]
    pub flow: Option<i64>,
    /// With `flow`: the response instead of the request.
    #[serde(default)]
    pub response: bool,
    /// With `flow`: the message as it was received, when a hook changed it.
    #[serde(default)]
    pub original: bool,
    /// The message's URL, for `{url}`. A flow has its own.
    #[serde(default)]
    pub url: Option<String>,
}

/// A message taken apart for a tool.
struct Taken {
    head: Vec<u8>,
    /// The body as it is on the wire.
    raw: Vec<u8>,
    /// The body with its codings undone.
    body: Vec<u8>,
    /// Codings were undone.
    decoded: bool,
}

impl Taken {
    fn new(
        head: Vec<u8>,
        raw: Vec<u8>,
        part: PipePart,
        limits: &oxytalon_http::DecodeLimits,
        notes: &mut Vec<String>,
    ) -> Result<Self, String> {
        if part == PipePart::Head {
            return Ok(Self {
                head,
                body: Vec::new(),
                raw,
                decoded: false,
            });
        }
        let d = oxytalon_http::decode_message(&head, &raw, false, limits);
        // A half-decoded body would be sent on as if it were whole.
        if !d.complete || d.limited || !d.remaining.is_empty() {
            let why = d.notes.first().cloned();
            return Err(format!(
                "the body cannot be decoded: {}",
                why.unwrap_or_else(|| "it is cut or damaged".into())
            ));
        }
        if !d.undone.is_empty() {
            notes.push(format!("body decoded ({})", d.undone.join(", ")));
        }
        Ok(Self {
            head,
            raw,
            body: d.body,
            decoded: !d.undone.is_empty(),
        })
    }

    /// A message whose body is to be taken as it is.
    fn plain(head: Vec<u8>, body: Vec<u8>) -> Self {
        Self {
            head,
            raw: body.clone(),
            body,
            decoded: false,
        }
    }

    fn input(&self, part: PipePart) -> Vec<u8> {
        match part {
            PipePart::Body => self.body.clone(),
            PipePart::Head => self.head.clone(),
            PipePart::Message => [self.head.as_slice(), &self.body].concat(),
        }
    }

    /// The message with the tool's output in place of the part.
    fn rebuild(&self, part: PipePart, out: Vec<u8>) -> Result<Vec<u8>, String> {
        if part != PipePart::Body && out.trim_ascii().is_empty() {
            return Err("the tool wrote nothing, so there is no message left".into());
        }
        let (head, body) = match part {
            PipePart::Body => (self.head.clone(), out),
            PipePart::Head => return Ok([head_lines(&self.head, &out), self.raw.clone()].concat()),
            PipePart::Message => {
                let (h, b) = split_message(&out);
                (head_lines(&self.head, &h), b)
            }
        };
        let head = if self.decoded {
            crate::hooks::without_codings(&head, head.first() == Some(&b':'), body.len())
        } else {
            set_content_length(&head, body.len())
        };
        Ok([head, body].concat())
    }
}

/// A tool's head in the line endings the original used (most tools write
/// LF), ended by one empty line.
fn head_lines(original: &[u8], out: &[u8]) -> Vec<u8> {
    let eol: &[u8] = if original.windows(2).any(|w| w == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    };
    let mut head = Vec::with_capacity(out.len() + 4);
    for line in out.trim_ascii_end().split(|b| *b == b'\n') {
        head.extend_from_slice(line.strip_suffix(b"\r").unwrap_or(line));
        head.extend_from_slice(eol);
    }
    head.extend_from_slice(eol);
    head
}

impl Engine {
    fn stored_pipes(&self) -> Result<Vec<PipeTool>, Error> {
        match self.store().setting(SETTING)? {
            None => Ok(Vec::new()),
            Some(v) => {
                serde_json::from_value(v).map_err(|e| Error::internal(format!("{SETTING}: {e}")))
            }
        }
    }

    /// Whether external tools may run.
    pub fn pipes_allowed(&self) -> Result<bool, Error> {
        match self.store().setting(ENABLED_SETTING)? {
            None => Ok(false),
            Some(v) => serde_json::from_value::<ShellSettings>(v)
                .map(|s| s.enabled)
                .map_err(|e| Error::internal(format!("{ENABLED_SETTING}: {e}"))),
        }
    }

    /// The saved tools and whether they may run.
    pub fn pipes(&self) -> Result<PipesView, Error> {
        Ok(PipesView {
            allowed: self.pipes_allowed()?,
            tools: self.stored_pipes()?,
        })
    }

    /// Switch running external tools on or off. Person-only, audited
    /// `pipes.allow`. The tools stay saved.
    pub fn set_pipes_allowed(&self, actor: &Origin, on: bool) -> Result<PipesView, Error> {
        crate::agent::human_only(actor, "switch external tools on or off")?;
        let v = serde_json::to_value(ShellSettings { enabled: on })
            .map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            ENABLED_SETTING,
            &v,
            "pipes.allow",
            &json!({ "allowed": on }),
        )?;
        self.pipes()
    }

    /// Replace the tools. Person-only, audited `pipes.set` with what each
    /// tool runs. They can be saved while pipes are off.
    pub fn set_pipes(&self, actor: &Origin, tools: Vec<PipeTool>) -> Result<PipesView, Error> {
        crate::agent::human_only(actor, "change the external tools")?;
        if tools.len() > MAX_TOOLS {
            return Err(Error::invalid(format!("at most {MAX_TOOLS} tools")));
        }
        let mut seen = std::collections::BTreeSet::new();
        for t in &tools {
            t.check()?;
            if !seen.insert(t.id.as_str()) {
                return Err(Error::invalid(format!("tool {:?} is listed twice", t.id)));
            }
        }
        let v = serde_json::to_value(&tools).map_err(|e| Error::internal(e.to_string()))?;
        self.store()
            .set_setting(actor, SETTING, &v, "pipes.set", &json!({ "tools": v }))?;
        self.pipes()
    }

    /// Whether `actor` may run external tools now.
    pub(crate) fn pipe_gate(&self, actor: &Origin) -> Result<(), Error> {
        crate::agent::human_only(actor, "run external tools")?;
        if !self.pipes_allowed()? {
            return Err(Error::permission_denied(
                "external tools are switched off (a person switches them on: oxytalon pipe allow on)",
            ));
        }
        Ok(())
    }

    /// The saved tool with this id, if it is switched on.
    pub(crate) fn pipe_tool(&self, id: &str) -> Result<PipeTool, Error> {
        let tool = self
            .stored_pipes()?
            .into_iter()
            .find(|t| t.id == id)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::NotFound,
                    format!("no external tool {id:?} (oxytalon pipe list)"),
                )
            })?;
        if !tool.enabled {
            return Err(Error::invalid(format!(
                "external tool {id:?} is switched off (oxytalon pipe enable {id})"
            )));
        }
        // The stored list is checked when saved; checked again because a
        // project file can come from somebody else.
        tool.check()?;
        Ok(tool)
    }

    fn pipe_dir(&self) -> PathBuf {
        // An encrypted project keeps it in memory where the system has files
        // there; it is readable for as long as the tool runs.
        let memory = Path::new("/dev/shm");
        if cfg!(target_os = "linux") && self.store().is_encrypted() && memory.is_dir() {
            return memory.into();
        }
        // Owner-only, like everything in the project directory.
        self.project.join("run")
    }

    /// Run a tool on a selection, a message or a stored flow. Person-only,
    /// audited `pipe.run` (the tool and hashes, never the bytes). Blocks
    /// until the tool ends. A tool that fails is `state: "error"`.
    pub fn run_pipe(&self, actor: &Origin, r: RunPipeReq) -> Result<Value, Error> {
        self.pipe_gate(actor)?;
        let tool = match r.draft {
            Some(_) if !r.tool.is_empty() => {
                return Err(Error::invalid("give a tool or a draft, not both"));
            }
            Some(d) => {
                d.check()?;
                d
            }
            None => self.pipe_tool(&r.tool)?,
        };
        let mut notes = Vec::new();
        let mut url = r.url.filter(|u| !u.is_empty());
        let limits = self.decode_limits();
        let mut taken = None;
        let input = match (&r.data, &r.message, r.flow) {
            (Some(d), None, None) => b64(d, "data")?,
            (None, Some(m), None) => {
                let (head, raw) = split_message(&b64(m, "message")?);
                let t = if r.decoded {
                    Taken::plain(head, raw)
                } else {
                    Taken::new(head, raw, tool.part, &limits, &mut notes).map_err(Error::invalid)?
                };
                let input = t.input(tool.part);
                taken = Some(t);
                input
            }
            (None, None, Some(id)) => {
                let reader = self.reader();
                let flow = reader.flow(id)?;
                let (sent, original) = if r.response {
                    let sent = flow
                        .response
                        .as_ref()
                        .ok_or_else(|| Error::invalid(format!("flow {id} has no response")))?;
                    (sent, flow.original_response.as_ref())
                } else {
                    (&flow.request, flow.original_request.as_ref())
                };
                let side = original.filter(|_| r.original).unwrap_or(sent);
                url = Some(crate::flow_search::url_of(&flow));
                let raw = reader.body(side.body_hash.as_deref())?;
                // Shown, not sent on: what can be read of a damaged or cut
                // body is enough.
                let d =
                    oxytalon_http::decode_message(&side.head, &raw, side.body_truncated, &limits);
                notes.extend(d.notes);
                if side.body_truncated {
                    notes.push("the body was cut when it was captured".into());
                }
                match tool.part {
                    PipePart::Body => d.body,
                    PipePart::Head => side.head.clone(),
                    PipePart::Message => [side.head.as_slice(), &d.body].concat(),
                }
            }
            _ => {
                return Err(Error::invalid(
                    "give one of data (a selection), message or flow",
                ));
            }
        };
        if input.len() > MAX_INPUT {
            return Err(Error::invalid(format!(
                "the input is larger than {MAX_INPUT} bytes"
            )));
        }
        let ran = tool.run(&input, url.as_deref(), &self.pipe_dir());
        let result = ran.and_then(|run| {
            if run.stdout.len() >= MAX_SHELL_OUTPUT && taken.is_some() {
                return Err(format!(
                    "the output is larger than {MAX_SHELL_OUTPUT} bytes"
                ));
            }
            notes.extend(run.notes);
            if run.stdout.is_empty() {
                notes.push("the tool wrote nothing".into());
            }
            match &taken {
                Some(t) => t.rebuild(tool.part, run.stdout),
                None => Ok(run.stdout),
            }
        });
        let hash = |b: &[u8]| hex(&Sha256::digest(b));
        let args = json!({
            "tool": tool.id,
            "runs": tool.describe(),
            "flow": r.flow,
            "input_bytes": input.len(),
            "input_sha256": hash(&input),
            "output_sha256": result.as_ref().ok().map(|o| hash(o)),
        });
        self.store().append_audit(
            actor,
            "pipe.run",
            &args,
            if result.is_ok() { "ok" } else { "error" },
        )?;
        let mut v = json!({"tool": tool.id, "title": tool.title, "notes": notes});
        match result {
            Err(e) => {
                v["state"] = json!("error");
                v["error"] = json!(e);
            }
            Ok(out) => {
                v["state"] = json!("ok");
                v["length"] = json!(out.len());
                match std::str::from_utf8(&out) {
                    Ok(t) => v["text"] = json!(t),
                    Err(_) => v["base64"] = json!(b64_encode(&out)),
                }
            }
        }
        Ok(v)
    }

    /// A workflow's `pipe` step (the run's audit entry covers it).
    pub(crate) fn pipe_step(
        &self,
        actor: &Origin,
        req: &PipeRequest,
    ) -> Result<Result<Vec<u8>, String>, HostError> {
        let tool = self
            .pipe_gate(actor)
            .and_then(|()| self.pipe_tool(&req.tool))
            .map_err(|e| HostError::Failed(e.message))?;
        if req.input.len() > MAX_INPUT {
            return Err(HostError::Failed(format!(
                "the input is larger than {MAX_INPUT} bytes"
            )));
        }
        let url = step_url(req);
        Ok(tool
            .run(&req.input, url.as_deref(), &self.pipe_dir())
            .map(|r| r.stdout))
    }
}

/// The URL of a run's input: its target with the request's path.
fn step_url(req: &PipeRequest) -> Option<String> {
    let target = req.target.as_deref()?;
    let path = req.request.as_deref().map(|r| flow_of(r, None).target);
    Some(match path {
        Some(p) if is_web_url(&p) => p,
        Some(p) if p.starts_with('/') => format!("{}{p}", target.trim_end_matches('/')),
        _ => target.to_string(),
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(v: Value) -> PipeTool {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn tools_are_checked() {
        for ok in [
            json!({"id": "jq", "title": "jq", "args": ["jq", ".a"]}),
            json!({"id": "up", "title": "Up", "command": "tr a-z A-Z | rev"}),
            json!({"id": "f", "title": "F", "args": ["file", "-b", "{file}", "--u={url}"]}),
        ] {
            tool(ok).check().unwrap();
        }
        for (bad, why) in [
            (json!({"id": "a b", "title": "x", "args": ["jq"]}), "id"),
            (json!({"id": "a", "title": "", "args": ["jq"]}), "title"),
            (json!({"id": "a", "title": "x"}), "args"),
            (
                json!({"id": "a", "title": "x", "args": ["jq"], "command": "jq"}),
                "not both",
            ),
            (json!({"id": "a", "title": "x", "args": [""]}), "program"),
            (
                json!({"id": "a", "title": "x", "args": ["{url}"]}),
                "program",
            ),
            (
                json!({"id": "a", "title": "x", "args": ["./tool"]}),
                "relative",
            ),
            (
                json!({"id": "a", "title": "x", "command": "curl {url}"}),
                "only in args",
            ),
            (
                json!({"id": "a", "title": "x", "command": "cat {file}"}),
                "only in args",
            ),
            (
                json!({"id": "a", "title": "x", "args": ["jq"], "timeout_s": 0}),
                "timeout",
            ),
            (
                json!({"id": "a", "title": "x", "args": ["jq"], "timeout_s": 121}),
                "timeout",
            ),
        ] {
            let e = tool(bad.clone()).check().unwrap_err();
            assert!(e.message.contains(why), "{bad}: {}", e.message);
        }
        assert!(
            serde_json::from_value::<PipeTool>(json!({"id": "a", "title": "x", "arg": []}))
                .is_err()
        );
    }

    #[test]
    fn placeholders_fill_once_and_stay_one_argument() {
        let f = std::ffi::OsStr::new("/t/in");
        let url = "https://a.test/?q={file} ;id";
        assert_eq!(fill("{url}", Some(f), url), url);
        assert_eq!(fill("--in={file}:{x}{", Some(f), url), "--in=/t/in:{x}{");
    }

    fn taken(raw: &[u8], part: PipePart) -> Result<Taken, String> {
        let (h, b) = split_message(raw);
        Taken::new(
            h,
            b,
            part,
            &oxytalon_http::DecodeLimits::default(),
            &mut Vec::new(),
        )
    }

    #[test]
    fn messages_are_rebuilt_around_the_output() {
        let raw = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\nabc";
        let t = taken(raw, PipePart::Body).unwrap();
        assert_eq!(t.input(PipePart::Body), b"abc");
        assert_eq!(
            t.rebuild(PipePart::Body, b"abcde".to_vec()).unwrap(),
            b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nabcde"
        );
        // A tool that writes LF and a whole message.
        assert_eq!(
            t.rebuild(
                PipePart::Message,
                b"PUT /x HTTP/1.1\nHost: a.test\n\nhi\n".to_vec()
            )
            .unwrap(),
            b"PUT /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\n\r\nhi\n"
        );
        assert!(t.rebuild(PipePart::Message, b" \n".to_vec()).is_err());
        // Only the head: the body keeps its bytes.
        let t = taken(raw, PipePart::Head).unwrap();
        assert_eq!(
            t.rebuild(
                PipePart::Head,
                b"POST /y HTTP/1.1\nContent-Length: 3\n".to_vec()
            )
            .unwrap(),
            b"POST /y HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc"
        );
    }

    #[test]
    fn codings_are_undone_and_a_damaged_body_is_refused() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let t = taken(raw, PipePart::Body).unwrap();
        assert_eq!(t.input(PipePart::Body), b"abc");
        assert_eq!(
            t.rebuild(PipePart::Body, b"xy".to_vec()).unwrap(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nxy"
        );
        let cut = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nnot gzip";
        assert!(
            taken(cut, PipePart::Body)
                .err()
                .unwrap()
                .contains("decoded")
        );
        assert!(taken(cut, PipePart::Head).is_ok());
        // Shown decoded (Intercept): the head keeps its codings, which
        // forwarding a decoded edit takes out.
        let (h, b) = split_message(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 9\r\n\r\nabc",
        );
        assert_eq!(
            Taken::plain(h, b)
                .rebuild(PipePart::Body, b"wxyz".to_vec())
                .unwrap(),
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nwxyz"
        );
    }

    #[cfg(unix)]
    #[test]
    fn tools_run_without_a_shell_and_leave_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let run = |v: Value, input: &[u8], url: Option<&str>| {
            tool(v).run(input, url, dir.path()).map(|r| r.stdout)
        };
        let t = |args: Value| json!({"id": "t", "title": "t", "args": args});
        assert_eq!(
            run(t(json!(["tr", "a-z", "A-Z"])), b"abc", None).unwrap(),
            b"ABC"
        );
        assert_eq!(
            run(t(json!(["cat", "{file}"])), b"in a file", None).unwrap(),
            b"in a file"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        // A URL from traffic stays one argument, whatever it holds.
        let url = "https://a.test/$(id);echo x|y `z`";
        assert_eq!(
            run(t(json!(["printf", "%s", "{url}"])), b"", Some(url)).unwrap(),
            url.as_bytes()
        );
        assert!(run(t(json!(["printf", "{url}"])), b"", None).is_err());
        assert!(run(t(json!(["printf", "{url}"])), b"", Some("-x")).is_err());
        // The newline a tool adds goes; one the input had stays.
        assert_eq!(run(t(json!(["echo", "hi"])), b"x", None).unwrap(), b"hi");
        assert_eq!(run(t(json!(["cat"])), b"x\n", None).unwrap(), b"x\n");
        let e = run(t(json!(["no-such-tool-here"])), b"", None).unwrap_err();
        assert!(e.contains("no-such-tool-here"), "{e}");
        let e = run(
            json!({"id": "t", "title": "t", "args": ["sleep", "5"], "timeout_s": 1}),
            b"",
            None,
        )
        .unwrap_err();
        assert!(e.contains("killed after 1 s"), "{e}");
    }
}
