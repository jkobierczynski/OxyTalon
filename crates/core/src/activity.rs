//! What goes on in the server, for the Logger and live views: every call an
//! AI agent makes, reads and refused ones included, and the lines of the
//! daemon's own log. Requests, jobs, findings and audited actions have
//! records of their own (see [`crate::logger`]).
//!
//! What a person's own clients read is left out: the desktop app asks
//! something all the time, and what people change is audited.
//!
//! An agent's arguments and the log hold text that somebody else wrote and
//! can hold credentials, so both are made visible and searched for
//! credentials before they are stored or shown.

use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode, Origin, text::visible_line};
use oxytalon_store::server_log::ServerEntry;

use crate::{Engine, EventKind};

/// The longest text of an entry, in characters.
pub const DETAIL_MAX: usize = 1000;
/// The longest arguments and error read; the rest is cut off before it is
/// searched for credentials.
const READ_MAX: usize = 16 << 10;
const NAME_MAX: usize = 100;
/// Log lines that wait to be stored; further ones are only counted.
const WAITING_MAX: usize = 250;
/// How long a log line waits at most.
const STORE_EVERY: Duration = Duration::from_millis(250);

/// A call an agent made.
#[derive(Debug, Clone, Default)]
pub struct AgentCall {
    /// The tool, or `connect`.
    pub tool: String,
    /// Its arguments, as JSON.
    pub args: String,
    /// `ok`, `cancelled` or an error code.
    pub result: String,
    /// What went wrong.
    pub error: String,
    pub duration_ms: u64,
}

/// How much a line of the log matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warning,
    Error,
}

struct Line {
    ts_ms: i64,
    level: Level,
    part: String,
    text: String,
}

#[derive(Default)]
struct Waiting {
    lines: VecDeque<Line>,
    lost: u64,
}

/// The log belongs to the process, and is written to before there is an
/// engine.
static WAITING: Mutex<Option<Waiting>> = Mutex::new(None);

thread_local! {
    /// Set while this thread stores lines: what that logs is not a line to
    /// store, or a store that fails would never come to rest.
    static STORING: Cell<bool> = const { Cell::new(false) };
}

fn waiting() -> std::sync::MutexGuard<'static, Option<Waiting>> {
    WAITING.lock().unwrap_or_else(|p| p.into_inner())
}

/// Set once this process has an encrypted project open.
static NO_TEXT: AtomicBool = AtomicBool::new(false);

/// The text of the log names hosts, addresses and engagements, so a file of
/// its own must not have it while an encrypted project is open: there it goes
/// to the Logger alone. For the rest of the process, whose last lines are
/// about the project too.
pub(crate) fn keep_text_out_of_the_log() {
    NO_TEXT.store(true, Relaxed);
}

/// Whether a file that holds the log may say when and where only.
pub fn is_text_kept_out() -> bool {
    NO_TEXT.load(Relaxed)
}

fn elsewhere() -> &'static str {
    match is_text_kept_out() {
        true => "daemon.log has where they came from",
        false => "they are in daemon.log only",
    }
}

/// Keep the lines given to [`log_line`] from now on. For the daemon: no other
/// process has an engine that stores them.
pub fn keep_log() {
    waiting().get_or_insert_default();
}

/// A line of this process's log. Never waits, and safe to call from a log
/// subscriber: it writes no log itself.
pub fn log_line(level: Level, part: &str, text: &str) {
    if STORING.get() {
        return;
    }
    if let Some(w) = waiting().as_mut() {
        if w.lines.len() >= WAITING_MAX {
            w.lost += 1;
            return;
        }
        w.lines.push_back(Line {
            ts_ms: oxytalon_store::now_ms(),
            level,
            part: part.into(),
            text: text.into(),
        });
    }
}

/// The start of `s`, at most `max` bytes.
fn head(s: &str, max: usize) -> &str {
    &s[..s.floor_char_boundary(max)]
}

fn cut(s: String, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s,
    }
}

impl Engine {
    /// An agent made a call. What others call is not kept.
    pub fn agent_called(&self, actor: &Origin, call: AgentCall) -> Result<(), Error> {
        if !matches!(actor, Origin::Agent(_)) {
            return Ok(());
        }
        let result = match call.result.as_str() {
            "ok" | "cancelled" => call.result.as_str(),
            code => {
                serde_json::from_value::<ErrorCode>(code.into()).map_or("failed", ErrorCode::as_str)
            }
        };
        let mut detail = head(&call.args, READ_MAX).to_string();
        if !call.error.is_empty() {
            detail = format!("{} | {detail}", head(&call.error, READ_MAX));
        }
        self.keep(
            &self.hider(),
            oxytalon_store::now_ms(),
            ServerEntry {
                kind: "call",
                actor: actor.to_string(),
                name: call.tool,
                detail,
                result: result.into(),
                duration_ms: Some(call.duration_ms),
            },
        )
    }

    /// Store the lines of the log that wait.
    pub fn store_log_lines(&self) -> Result<(), Error> {
        STORING.set(true);
        let r = self.store_waiting();
        STORING.set(false);
        r
    }

    fn store_waiting(&self) -> Result<(), Error> {
        let Some(w) = waiting().as_mut().map(std::mem::take) else {
            return Ok(());
        };
        if w.lines.is_empty() {
            return Ok(());
        }
        let hider = self.hider();
        let lost = (w.lost > 0).then(|| Line {
            ts_ms: oxytalon_store::now_ms(),
            level: Level::Warning,
            part: "logger".into(),
            text: format!("{} more lines came too fast; {}", w.lost, elsewhere()),
        });
        for l in w.lines.into_iter().chain(lost) {
            self.keep(
                &hider,
                l.ts_ms,
                ServerEntry {
                    kind: "server",
                    actor: Origin::System.to_string(),
                    name: l.part,
                    detail: head(&l.text, READ_MAX).into(),
                    result: match l.level {
                        Level::Info => "ok",
                        Level::Warning => "warning",
                        Level::Error => "error",
                    }
                    .into(),
                    duration_ms: None,
                },
            )?;
        }
        Ok(())
    }

    /// Store the log's lines as they come, until the engine closes.
    pub fn store_log(self: &Arc<Self>) {
        if waiting().is_none() {
            return;
        }
        let weak = Arc::downgrade(self);
        let started = std::thread::Builder::new()
            .name("oxytalon-log".into())
            .spawn(move || {
                while let Some(e) = weak.upgrade() {
                    // Not logged: that would be a next line to store.
                    let _ = e.store_log_lines();
                    drop(e);
                    std::thread::sleep(STORE_EVERY);
                }
            });
        if let Err(e) = started {
            tracing::warn!(error = %e, "the server's log is not in the Logger");
        }
    }

    fn keep(
        &self,
        hider: &crate::hide::Hider,
        ts_ms: i64,
        mut e: ServerEntry,
    ) -> Result<(), Error> {
        e.name = cut(visible_line(&hider.text(head(&e.name, READ_MAX))), NAME_MAX);
        e.detail = cut(visible_line(&hider.text(&e.detail)), DETAIL_MAX);
        let id = self.store().record_server_entry_at(ts_ms, &e)?;
        self.publish_as(
            e.actor,
            EventKind::ServerActivity {
                kind: e.kind,
                id,
                at_ms: ts_ms,
                name: e.name,
                detail: e.detail,
                result: e.result,
            },
        );
        Ok(())
    }
}
