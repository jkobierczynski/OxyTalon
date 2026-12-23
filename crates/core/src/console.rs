//! Streaming shell consoles: a person starts a long-running command on the
//! daemon's host and watches its output stream live, with a Stop button —
//! the "terminal where a shell command is running" a workflow can open.
//!
//! A console runs a command with `/bin/sh -c` (`cmd /C` on Windows), captures
//! its standard output and error on reader threads and keeps them in a bounded
//! ring buffer the clients poll ([`Engine::get_console`]); a waiter thread
//! records the exit. It is **person-only** and gated on the `console.shell`
//! setting (off by default), the same security line as the pane and workflow
//! shell steps, and is **never** available to agents. There is no interactive
//! input and no pseudo-terminal: a console runs a command and streams what it
//! prints. Consoles are in memory only (not persisted) and every running one
//! is killed when the daemon stops.

use std::collections::HashMap;
use std::io::Read;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode, Origin};
use oxytalon_store::now_ms;
use serde::Serialize;
use serde_json::json;

use crate::Engine;
use crate::agent::human_only;

/// The setting that allows consoles (absent: off). Separate from the pane
/// (`panes.shell`) and workflow (`workflows.shell`) shell switches, so each
/// surface is turned on by itself.
pub const SHELL_SETTING: &str = "console.shell";
/// Most consoles at once (running and finished).
pub const MAX_CONSOLES: usize = 32;
/// Most output bytes kept per console; older output is dropped and counted.
pub const MAX_OUTPUT: usize = 4 * 1024 * 1024;
/// Longest command accepted.
pub const MAX_COMMAND: usize = 8 * 1024;
/// Largest single read from a console's output.
const READ_CHUNK: usize = 64 * 1024;

/// A console, as a client sees it.
#[derive(Debug, Clone, Serialize)]
pub struct ConsoleInfo {
    pub id: u64,
    pub command: String,
    /// `running`, `exited`, `stopped` or `failed`.
    pub state: String,
    pub started_ms: i64,
    pub ended_ms: Option<i64>,
    /// The process's exit code, where it ended with one.
    pub exit: Option<i32>,
    /// Output bytes dropped from the front of the buffer (0 while it fits).
    pub dropped: u64,
}

/// One slice of a console's output, in arrival order.
///
/// The bytes are serialized as a UTF-8-lossy `text` field (not a raw byte
/// array), which is what the CLI and the desktop read; a console streams
/// text, so this is what every client wants.
#[derive(Debug, Clone, Serialize)]
pub struct ConsoleChunk {
    pub seq: u64,
    /// `stdout` or `stderr`.
    pub stream: String,
    #[serde(rename = "text", serialize_with = "data_as_text")]
    pub data: Vec<u8>,
}

/// Serialize a chunk's bytes as a string, so clients read `chunk["text"]`.
fn data_as_text<S: serde::Serializer>(data: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&String::from_utf8_lossy(data))
}

/// A console's output since a given sequence number (see [`Engine::get_console`]).
#[derive(Debug, Clone, Serialize)]
pub struct ConsoleOutput {
    pub info: ConsoleInfo,
    pub chunks: Vec<ConsoleChunk>,
    /// The sequence number to pass as `after` on the next poll.
    pub next_seq: u64,
}

/// The mutable state behind one console, shared with its reader and waiter
/// threads.
struct Console {
    info: ConsoleInfo,
    chunks: Vec<ConsoleChunk>,
    next_seq: u64,
    bytes: usize,
    /// The child process, so [`Engine::stop_console`] can kill it; cleared
    /// once it has ended.
    child: Option<Arc<Mutex<Child>>>,
    /// Set by `stop_console`, so the waiter reports `stopped`, not `exited`.
    stopped: Arc<AtomicBool>,
}

impl Console {
    /// Append output, dropping whole chunks from the front past [`MAX_OUTPUT`].
    fn push(&mut self, stream: &'static str, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        self.bytes += data.len();
        let seq = self.next_seq;
        self.next_seq += 1;
        self.chunks.push(ConsoleChunk {
            seq,
            stream: stream.to_string(),
            data,
        });
        while self.bytes > MAX_OUTPUT && self.chunks.len() > 1 {
            let gone = self.chunks.remove(0);
            self.bytes -= gone.data.len();
            self.info.dropped += gone.data.len() as u64;
        }
    }
}

/// The engine's console registry.
#[derive(Default)]
pub struct Consoles {
    map: HashMap<u64, Arc<Mutex<Console>>>,
    next_id: u64,
}

impl Engine {
    /// Whether consoles are allowed (setting [`SHELL_SETTING`]).
    pub fn console_shell(&self) -> Result<bool, Error> {
        match self.store().setting(SHELL_SETTING)? {
            None => Ok(false),
            Some(v) => serde_json::from_value::<crate::panes::ShellSettings>(v)
                .map(|s| s.enabled)
                .map_err(|e| Error::internal(format!("{SHELL_SETTING}: {e}"))),
        }
    }

    /// Switch consoles on or off. Person-only, audited `console.shell.set`.
    pub fn set_console_shell(&self, actor: &Origin, enabled: bool) -> Result<bool, Error> {
        human_only(actor, "switch shell consoles")?;
        let v = serde_json::to_value(crate::panes::ShellSettings { enabled })
            .map_err(|e| Error::internal(e.to_string()))?;
        self.store().set_setting(
            actor,
            SHELL_SETTING,
            &v,
            "console.shell.set",
            &json!({ "enabled": enabled }),
        )?;
        Ok(enabled)
    }

    /// Start a console running `command` on the daemon's host. Person-only
    /// (agents never run shell commands), refused while [`SHELL_SETTING`] is
    /// off, audited `console.start`.
    pub fn start_console(&self, actor: &Origin, command: &str) -> Result<ConsoleInfo, Error> {
        if !self.console_shell()? {
            return Err(Error::permission_denied(
                "shell consoles are off: switch them on first (oxytalon console allow on)",
            ));
        }
        self.spawn_console(actor, Launch::Shell(command))
    }

    /// Spawn a console without the `console.shell` check. Still person-only.
    /// Used by [`Engine::start_console`] (after it checks the switch) and by
    /// the workflow `console` step (the workflow runner checks `workflows.shell`
    /// and the agent refusal before this is reached).
    fn spawn_console(&self, actor: &Origin, launch: Launch<'_>) -> Result<ConsoleInfo, Error> {
        human_only(actor, "start a console")?;
        // The display command: the shell command line, or the argv joined for
        // people to read (never re-parsed — the argv form is spawned element
        // by element, with no shell).
        let command = match &launch {
            Launch::Shell(s) => s.trim().to_string(),
            Launch::Argv(args) => display_argv(args),
        };
        if let Launch::Argv(args) = &launch {
            if args.first().map(|p| p.trim().is_empty()).unwrap_or(true) {
                return Err(Error::invalid("the program is empty"));
            }
            if args.iter().any(|a| a.bytes().any(|b| b == 0)) {
                return Err(Error::invalid("an argument holds a NUL byte"));
            }
        }
        if command.is_empty() {
            return Err(Error::invalid("the command is empty"));
        }
        if command.len() > MAX_COMMAND {
            return Err(Error::invalid(format!(
                "the command is longer than {MAX_COMMAND} bytes"
            )));
        }
        let mut consoles = self.consoles.lock().unwrap_or_else(|e| e.into_inner());
        let running = consoles
            .map
            .values()
            .filter(|c| c.lock().map(|c| c.info.state == "running").unwrap_or(false))
            .count();
        if running >= MAX_CONSOLES {
            return Err(Error::new(
                ErrorCode::Conflict,
                format!("{MAX_CONSOLES} consoles already running"),
            ));
        }

        #[cfg(windows)]
        let mut cmd = {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW: no console window flashes up.
            match &launch {
                Launch::Shell(s) => {
                    let mut c = std::process::Command::new("cmd");
                    c.arg("/C").raw_arg(s.trim()).creation_flags(0x0800_0000);
                    c
                }
                Launch::Argv(args) => {
                    // Spawned directly: the OS passes each element as one
                    // argument, so a flow value can never be read as a command.
                    let mut c = std::process::Command::new(&args[0]);
                    c.args(&args[1..]).creation_flags(0x0800_0000);
                    c
                }
            }
        };
        #[cfg(not(windows))]
        let mut cmd = {
            match &launch {
                Launch::Shell(s) => {
                    let mut c = std::process::Command::new("/bin/sh");
                    c.arg("-c").arg(s.trim());
                    c
                }
                Launch::Argv(args) => {
                    let mut c = std::process::Command::new(&args[0]);
                    c.args(&args[1..]);
                    c
                }
            }
        };
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| Error::internal(format!("cannot start the console: {e}")))?;

        consoles.next_id += 1;
        let id = consoles.next_id;
        let stopped = Arc::new(AtomicBool::new(false));
        let out = child.stdout.take();
        let err = child.stderr.take();
        let child = Arc::new(Mutex::new(child));
        let console = Arc::new(Mutex::new(Console {
            info: ConsoleInfo {
                id,
                command: command.to_string(),
                state: "running".to_string(),
                started_ms: now_ms(),
                ended_ms: None,
                exit: None,
                dropped: 0,
            },
            chunks: Vec::new(),
            next_seq: 0,
            bytes: 0,
            child: Some(child.clone()),
            stopped: stopped.clone(),
        }));
        consoles.map.insert(id, console.clone());
        drop(consoles);

        let mut readers = Vec::new();
        if let Some(out) = out {
            readers.push(reader_thread(console.clone(), "stdout", out));
        }
        if let Some(err) = err {
            readers.push(reader_thread(console.clone(), "stderr", err));
        }
        let waited = console.clone();
        std::thread::spawn(move || {
            let console = waited;
            // Poll for exit so `stop_console` can kill through the same lock.
            loop {
                let status = {
                    let mut c = child.lock().unwrap_or_else(|e| e.into_inner());
                    c.try_wait()
                };
                match status {
                    Ok(Some(s)) => {
                        // Let the readers drain the pipes, but do not block
                        // forever: a killed shell can leave a grandchild that
                        // keeps the pipe open, so a reader never sees EOF.
                        let grace = std::time::Instant::now();
                        while !readers.iter().all(|r| r.is_finished())
                            && grace.elapsed() < Duration::from_secs(2)
                        {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        let stopped = stopped.load(Ordering::SeqCst);
                        let code = s.code();
                        let mut c = console.lock().unwrap_or_else(|e| e.into_inner());
                        c.info.state = if stopped {
                            "stopped"
                        } else if matches!(code, Some(0)) {
                            "exited"
                        } else {
                            "failed"
                        }
                        .to_string();
                        c.info.exit = code;
                        c.info.ended_ms = Some(now_ms());
                        c.child = None;
                        return;
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                    Err(_) => {
                        let mut c = console.lock().unwrap_or_else(|e| e.into_inner());
                        c.info.state = "failed".to_string();
                        c.info.ended_ms = Some(now_ms());
                        c.child = None;
                        return;
                    }
                }
            }
        });

        let info = console
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .info
            .clone();
        self.store()
            .append_audit(actor, "console.start", &json!({ "id": id }), "ok")?;
        Ok(info)
    }

    /// Stop a running console (kills its process). Person-only, audited
    /// `console.stop`. A console that already ended is returned unchanged.
    pub fn stop_console(&self, actor: &Origin, id: u64) -> Result<ConsoleInfo, Error> {
        human_only(actor, "stop a console")?;
        let console = {
            let consoles = self.consoles.lock().unwrap_or_else(|e| e.into_inner());
            consoles
                .map
                .get(&id)
                .cloned()
                .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no console #{id}")))?
        };
        let child = {
            let c = console.lock().unwrap_or_else(|e| e.into_inner());
            c.stopped.store(true, Ordering::SeqCst);
            c.child.clone()
        };
        if let Some(child) = child {
            let mut child = child.lock().unwrap_or_else(|e| e.into_inner());
            let _ = child.kill();
        }
        self.store()
            .append_audit(actor, "console.stop", &json!({ "id": id }), "ok")?;
        let info = console
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .info
            .clone();
        Ok(info)
    }

    /// Every console, newest first. Person-only (consoles carry shell output).
    pub fn list_consoles(&self, actor: &Origin) -> Result<Vec<ConsoleInfo>, Error> {
        human_only(actor, "list consoles")?;
        let consoles = self.consoles.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ConsoleInfo> = consoles
            .map
            .values()
            .map(|c| c.lock().unwrap_or_else(|e| e.into_inner()).info.clone())
            .collect();
        out.sort_by_key(|b| std::cmp::Reverse(b.id));
        Ok(out)
    }

    /// A console's state and its output chunks with a sequence number greater
    /// than `after`. Person-only (consoles carry shell output).
    pub fn get_console(&self, actor: &Origin, id: u64, after: u64) -> Result<ConsoleOutput, Error> {
        human_only(actor, "read a console")?;
        let console = {
            let consoles = self.consoles.lock().unwrap_or_else(|e| e.into_inner());
            consoles
                .map
                .get(&id)
                .cloned()
                .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("no console #{id}")))?
        };
        let c = console.lock().unwrap_or_else(|e| e.into_inner());
        let chunks: Vec<ConsoleChunk> = c
            .chunks
            .iter()
            .filter(|k| k.seq >= after)
            .cloned()
            .collect();
        Ok(ConsoleOutput {
            next_seq: c.next_seq,
            chunks,
            info: c.info.clone(),
        })
    }

    /// Kill every running console. Called when the daemon stops.
    pub(crate) fn stop_all_consoles(&self) {
        let consoles = self.consoles.lock().unwrap_or_else(|e| e.into_inner());
        for c in consoles.map.values() {
            let child = {
                let c = c.lock().unwrap_or_else(|e| e.into_inner());
                c.stopped.store(true, Ordering::SeqCst);
                c.child.clone()
            };
            if let Some(child) = child {
                let mut child = child.lock().unwrap_or_else(|e| e.into_inner());
                let _ = child.kill();
            }
        }
    }

    /// Start a console for a workflow `console` step (see [`crate::workflows`]).
    /// The workflow runner checks the `workflows.shell` gate and refuses agents
    /// before this is reached (a `console` step counts as a shell step); this
    /// does not re-check `console.shell` (that switch governs the standalone
    /// console), but it still refuses agents.
    pub(crate) fn start_console_for_workflow(
        &self,
        actor: &Origin,
        command: &str,
        args: Option<&[String]>,
    ) -> Result<u64, Error> {
        let launch = match args {
            Some(args) => Launch::Argv(args),
            None => Launch::Shell(command),
        };
        self.spawn_console(actor, launch).map(|i| i.id)
    }
}

/// What a console runs: a shell command line, or a program and its arguments
/// spawned directly with no shell.
enum Launch<'a> {
    Shell(&'a str),
    Argv(&'a [String]),
}

/// Join an argv into one line for people to read. An element with a space,
/// tab, newline or quote, or an empty one, is wrapped in double quotes with
/// its quotes and backslashes escaped. This is for display only; the console
/// spawns the argv element by element, never this string.
fn display_argv(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            if a.is_empty() || a.bytes().any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'"')) {
                let escaped = a.replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{escaped}\"")
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The JSON request for the `console` command of a client.
#[derive(serde::Deserialize)]
struct StartReq {
    command: String,
}

#[derive(serde::Deserialize)]
struct IdReq {
    id: u64,
    #[serde(default)]
    after: u64,
}

#[derive(serde::Deserialize)]
struct ShellReq {
    enabled: bool,
}

/// JSON wrappers used by the API (`console.rs` is the engine side; the clients
/// speak JSON like the other person-only features).
impl Engine {
    /// Every console and whether consoles are switched on.
    pub fn console_list_json(&self, actor: &Origin) -> Result<serde_json::Value, Error> {
        let consoles = self.list_consoles(actor)?;
        Ok(json!({
            "shell_enabled": self.console_shell()?,
            "consoles": consoles,
        }))
    }

    /// Start a console; the request is `{"command": "..."}`.
    pub fn console_start_json(
        &self,
        actor: &Origin,
        json: &str,
    ) -> Result<serde_json::Value, Error> {
        let r: StartReq = serde_json::from_str(json)
            .map_err(|e| Error::invalid(format!("console start: {e}")))?;
        let info = self.start_console(actor, &r.command)?;
        serde_json::to_value(info).map_err(|e| Error::internal(e.to_string()))
    }

    /// Stop a console; the request is `{"id": N}`.
    pub fn console_stop_json(
        &self,
        actor: &Origin,
        json: &str,
    ) -> Result<serde_json::Value, Error> {
        let r: IdReq =
            serde_json::from_str(json).map_err(|e| Error::invalid(format!("console stop: {e}")))?;
        let info = self.stop_console(actor, r.id)?;
        serde_json::to_value(info).map_err(|e| Error::internal(e.to_string()))
    }

    /// A console's state and new output; the request is `{"id": N, "after": S}`.
    /// Output bytes come back as a (lossy) string, since a console streams text.
    pub fn console_get_json(&self, actor: &Origin, json: &str) -> Result<serde_json::Value, Error> {
        let r: IdReq =
            serde_json::from_str(json).map_err(|e| Error::invalid(format!("console get: {e}")))?;
        let out = self.get_console(actor, r.id, r.after)?;
        let chunks: Vec<serde_json::Value> = out
            .chunks
            .iter()
            .map(|c| {
                json!({
                    "seq": c.seq,
                    "stream": c.stream,
                    "text": String::from_utf8_lossy(&c.data),
                })
            })
            .collect();
        Ok(json!({
            "info": out.info,
            "next_seq": out.next_seq,
            "chunks": chunks,
        }))
    }

    /// Switch consoles on or off; the request is `{"enabled": bool}`.
    pub fn console_shell_set_json(
        &self,
        actor: &Origin,
        json: &str,
    ) -> Result<serde_json::Value, Error> {
        let r: ShellReq = serde_json::from_str(json)
            .map_err(|e| Error::invalid(format!("console shell: {e}")))?;
        let enabled = self.set_console_shell(actor, r.enabled)?;
        Ok(json!({ "shell_enabled": enabled }))
    }
}

/// Spawn a thread that reads a console pipe into its buffer until it ends.
fn reader_thread(
    console: Arc<Mutex<Console>>,
    stream: &'static str,
    mut pipe: impl Read + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = [0u8; READ_CHUNK];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut c = console.lock().unwrap_or_else(|e| e.into_inner());
                    c.push(stream, buf[..n].to_vec());
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SystemScopeSource;
    use oxytalon_model::scope::SystemScope;
    use oxytalon_net::Resolver;
    use oxytalon_store::Store;
    use std::sync::Arc;

    fn engine(dir: &std::path::Path) -> Arc<Engine> {
        drop(Store::create(dir).unwrap());
        Engine::open(
            dir,
            SystemScopeSource::Fixed(SystemScope::Absent),
            Resolver::System,
            "test",
        )
        .unwrap()
    }

    fn ms() -> i64 {
        now_ms()
    }

    /// A command that prints to stdout and stderr, for either platform.
    fn echo_both() -> &'static str {
        #[cfg(windows)]
        {
            "echo hello& echo oops 1>&2"
        }
        #[cfg(not(windows))]
        {
            "echo hello; echo oops >&2"
        }
    }

    /// A command that runs for about 30 seconds, for either platform.
    fn long_sleep() -> &'static str {
        #[cfg(windows)]
        {
            "ping -n 31 127.0.0.1 >NUL"
        }
        #[cfg(not(windows))]
        {
            "sleep 30"
        }
    }

    #[test]
    fn a_console_streams_output_and_ends() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path());
        let me = Origin::User("t".into());
        // Off by default.
        assert!(engine.start_console(&me, "echo hi").is_err());
        engine.set_console_shell(&me, true).unwrap();

        let info = engine.start_console(&me, echo_both()).unwrap();
        assert_eq!(info.state, "running");
        // Wait for it to finish.
        let start = ms();
        loop {
            let out = engine.get_console(&me, info.id, 0).unwrap();
            if out.info.state != "running" {
                let text: Vec<u8> = out.chunks.iter().flat_map(|c| c.data.clone()).collect();
                let text = String::from_utf8_lossy(&text);
                assert!(text.contains("hello"), "stdout: {text:?}");
                assert!(text.contains("oops"), "stderr: {text:?}");
                assert_eq!(out.info.state, "exited");
                assert_eq!(out.info.exit, Some(0));
                break;
            }
            assert!(ms() - start < 10_000, "console never ended");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    // The CLI and the desktop read each chunk's output from a `text` string
    // field; a byte-array `data` field would leave their output panes empty
    // (as happened before this was fixed). Assert the serialized JSON shape,
    // not the Rust struct — that is what the clients actually see.
    #[test]
    fn output_chunks_serialize_a_text_field() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path());
        let me = Origin::User("t".into());
        engine.set_console_shell(&me, true).unwrap();
        let info = engine.start_console(&me, echo_both()).unwrap();
        let start = ms();
        loop {
            let out = engine.get_console(&me, info.id, 0).unwrap();
            if out.info.state != "running" {
                let v = serde_json::to_value(&out).unwrap();
                let chunks = v["chunks"].as_array().expect("chunks array");
                assert!(!chunks.is_empty(), "no chunks: {v}");
                let joined: String = chunks.iter().filter_map(|c| c["text"].as_str()).collect();
                assert!(joined.contains("hello"), "text field missing output: {v}");
                for c in chunks {
                    assert!(c["text"].is_string(), "chunk has no text string: {c}");
                    assert!(c["data"].is_null(), "chunk still serializes raw data: {c}");
                }
                break;
            }
            assert!(ms() - start < 10_000, "console never ended");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_console_can_be_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path());
        let me = Origin::User("t".into());
        engine.set_console_shell(&me, true).unwrap();
        let info = engine.start_console(&me, long_sleep()).unwrap();
        engine.stop_console(&me, info.id).unwrap();
        let start = ms();
        loop {
            let out = engine.get_console(&me, info.id, 0).unwrap();
            if out.info.state != "running" {
                assert_eq!(out.info.state, "stopped");
                break;
            }
            assert!(ms() - start < 10_000, "console never stopped");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    // The no-shell spawn is the same code path on every platform; the test
    // uses /bin/echo, only guaranteed on Unix (and where the Linux CI runs).
    // The cross-platform guarantee that a flow value reaches the console as
    // one whole argument is covered by the workflow crate's
    // `console_argv_passes_each_value_as_one_argument`.
    #[cfg(unix)]
    #[test]
    fn the_argv_form_spawns_with_no_shell() {
        // A value taken from a flow (here one carrying shell metacharacters)
        // is passed to the program as one whole argument, so no shell
        // interprets it: /bin/echo prints it back unchanged. A shell would
        // have split on `;` and `&&` and run a second command.
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path());
        let me = Origin::User("t".into());
        engine.set_console_shell(&me, true).unwrap();
        let tricky = "evil.test; echo split && whoami";
        let args = vec!["/bin/echo".to_string(), tricky.to_string()];
        let id = engine
            .start_console_for_workflow(&me, "", Some(&args))
            .unwrap();
        // The display command shows the whole argv (the value quoted because
        // it has spaces), but it is never re-parsed.
        let start = ms();
        loop {
            let out = engine.get_console(&me, id, 0).unwrap();
            assert_eq!(
                out.info.command,
                format!("/bin/echo \"{tricky}\""),
                "display quotes the value but does not run it"
            );
            if out.info.state != "running" {
                let text: Vec<u8> = out.chunks.iter().flat_map(|c| c.data.clone()).collect();
                let text = String::from_utf8_lossy(&text);
                assert_eq!(out.info.state, "exited");
                assert!(
                    text.trim_end() == tricky,
                    "echo printed the value whole (no shell): {text:?}"
                );
                break;
            }
            if ms() - start > 10_000 {
                let _ = engine.stop_console(&me, id);
                panic!("echo never finished");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn agents_cannot_touch_consoles() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(dir.path());
        let me = Origin::User("t".into());
        engine.set_console_shell(&me, true).unwrap();
        let agent = Origin::Agent("bot".into());
        assert!(engine.start_console(&agent, "echo hi").is_err());
        assert!(engine.list_consoles(&agent).is_err());
        assert!(engine.set_console_shell(&agent, true).is_err());
        let info = engine.start_console(&me, "echo hi").unwrap();
        assert!(engine.get_console(&agent, info.id, 0).is_err());
        assert!(engine.stop_console(&agent, info.id).is_err());
    }
}
