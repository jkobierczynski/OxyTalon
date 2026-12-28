//! A browser started with the DevTools pipe and a command line the caller
//! made: what [`crate::Headless`] and the linked managed browser share.
//!
//! The pipe is also a leash: Chromium exits when its end closes, so a piped
//! browser never outlives the process that holds this value.

use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, Instant};

use oxytalon_model::Error;
use serde_json::{Value, json};

use crate::conn::{Connection, Events};
use crate::isolate::Isolation;
use crate::process::{self, Process};

/// How long a browser that closed its pipe may take to exit before it is
/// killed.
const EXIT_PATIENCE: Duration = Duration::from_secs(5);

/// A running browser on the DevTools pipe. Dropping it kills the browser.
pub struct Piped {
    version: Value,
    conn: Connection,
    events: Option<Events>,
    process: Process,
}

impl Piped {
    /// Start `browser` with `args`, which must hold
    /// `--remote-debugging-pipe`; returns once it answers
    /// `Browser.getVersion`. A browser that does not answer within
    /// `start_timeout` is killed.
    pub async fn launch(
        browser: &Path,
        args: Vec<OsString>,
        start_timeout: Duration,
    ) -> Result<Piped, Error> {
        Piped::launch_in(None, browser, args, start_timeout).await
    }

    /// The same, inside `isolation` when there is one. It must be kept as
    /// long as the browser runs.
    pub async fn launch_in(
        isolation: Option<&Isolation>,
        browser: &Path,
        args: Vec<OsString>,
        start_timeout: Duration,
    ) -> Result<Piped, Error> {
        let spawned = match isolation {
            Some(i) => {
                let (program, args) = i.command.line(args);
                i.start(move || process::spawn(&program, args)).await?
            }
            None => {
                let path = browser.to_path_buf();
                tokio::task::spawn_blocking(move || process::spawn(&path, args))
                    .await
                    .map_err(|e| Error::internal(e.to_string()))?
            }
        };
        let (mut process, pipes) = spawned
            .map_err(|e| Error::internal(format!("cannot start {}: {e}", browser.display())))?;
        let (conn, events) = Connection::start(pipes.0, pipes.1);
        let version = conn
            .call_in(None, "Browser.getVersion", json!({}), start_timeout)
            .await;
        let e = match version {
            Ok(version) => {
                return Ok(Piped {
                    version,
                    conn,
                    events: Some(events),
                    process,
                });
            }
            Err(e) => e,
        };
        conn.shutdown();
        let tail = tokio::task::spawn_blocking(move || {
            // Let the browser finish writing why it failed.
            std::thread::sleep(Duration::from_millis(100));
            let tail = process.stderr_tail();
            process.kill();
            tail
        })
        .await
        .map_err(|e| Error::internal(e.to_string()))?;
        Err(Error::internal(format!(
            "{} did not start as a DevTools browser: {e}{}",
            browser.display(),
            if tail.is_empty() {
                String::new()
            } else {
                format!("; its output ends with: {}", last_lines(&tail, 5))
            }
        )))
    }

    /// `Browser.getVersion` as the browser answered it.
    pub fn version(&self) -> &Value {
        &self.version
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// The event stream (once; there is one reader).
    pub fn take_events(&mut self) -> Option<Events> {
        self.events.take()
    }

    pub fn pid(&self) -> u32 {
        self.process.pid
    }

    /// Wait for the browser to exit, however long that takes, and return its
    /// exit code (Unix; unknown on Windows). Blocking.
    pub fn wait(mut self) -> Option<i32> {
        while !self.conn.is_closed() {
            if let Some(code) = self.process.try_exit() {
                return code;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        self.reap(EXIT_PATIENCE)
    }

    /// Close the pipe, give the browser `patience` to exit, then kill it.
    /// Blocking.
    pub(crate) fn reap(&mut self, patience: Duration) -> Option<i32> {
        self.conn.shutdown();
        let deadline = Instant::now() + patience;
        loop {
            if let Some(code) = self.process.try_exit() {
                return code;
            }
            if Instant::now() >= deadline || cfg!(windows) {
                self.process.kill();
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Stop the browser now. Blocking, but short.
    pub fn kill(&mut self) {
        self.conn.shutdown();
        self.process.kill();
    }
}

impl Drop for Piped {
    fn drop(&mut self) {
        self.kill();
    }
}

fn last_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join(" | ")
}
