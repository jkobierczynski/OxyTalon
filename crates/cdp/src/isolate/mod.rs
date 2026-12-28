//! The managed browser's isolation mode (`oxytalon browser --isolated`),
//! for targets that may attack the tester's browser.
//!
//! A managed browser is made to be quiet, not to be hardened: Safe Browsing
//! and component updates are off. What stands between a hostile page and
//! the person's files is Chromium's own sandbox alone. This mode puts a
//! second wall of the operating system around the whole browser, so a page
//! that breaks out of the first still finds none of the person's files, and
//! no network but the project's proxy.
//!
//! It fails closed: where the wall cannot be built, nothing is started.
//! That is so on Windows, where what was tried did not hold, and on macOS,
//! where nothing has been tested: docs/FEATURES.md, "Isolated browser".

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use oxytalon_model::Error;

#[cfg(target_os = "linux")]
mod linux;

/// The `oxytalon` command (hidden) that runs inside the isolation and hands
/// the browser's connections to the proxy.
pub const RELAY_COMMAND: &str = "browser-relay";

/// The proxy's socket, in the profile directory (owner-only, and removed
/// with it).
#[cfg(target_os = "linux")]
pub(crate) const SOCKET_NAME: &str = "oxytalon-proxy.sock";

/// Switches that take away Chromium's own sandbox, which this mode keeps.
const WEAKENING: &[&str] = &[
    "--single-process",
    "--in-process-gpu",
    "--no-zygote",
    "--disable-site-isolation-trials",
    "--disable-site-isolation-for-policy",
    "--browser-subprocess-path",
    "--renderer-cmd-prefix",
    "--utility-cmd-prefix",
    "--ppapi-plugin-launcher",
    "--gpu-launcher",
];

/// What to isolate.
pub struct Spec<'a> {
    pub browser: &'a Path,
    /// The launch's profile: the one directory the browser may write to.
    pub profile: &'a Path,
    /// The proxy: the one address the browser may reach.
    pub proxy: SocketAddr,
    /// Whether the browser opens no window.
    pub headless: bool,
    /// The `oxytalon` program, part of which runs inside.
    pub helper: Option<&'a Path>,
}

/// Start `program` with `args` and the browser's own arguments after them.
#[derive(Debug, Clone)]
pub struct Command {
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

impl Command {
    /// The whole command line for a browser with `args`.
    pub fn line(&self, args: Vec<OsString>) -> (PathBuf, Vec<OsString>) {
        let mut all = self.args.clone();
        all.extend(args);
        (self.program.clone(), all)
    }
}

/// The isolation of one browser. The browser is killed when it is dropped.
#[derive(Debug)]
pub struct Isolation {
    /// What isolates it, for people and the audit log.
    pub by: &'static str,
    /// What this machine's isolation does not keep out.
    pub notes: Vec<String>,
    /// The proxy and the profile as the browser finds them inside.
    pub proxy: SocketAddr,
    pub profile: PathBuf,
    pub command: Command,
    keeper: Keeper,
    #[cfg(target_os = "linux")]
    _outside: linux::Outside,
}

impl Isolation {
    /// Run `start`, which starts [`Isolation::command`], where the browser
    /// can live on: Linux ends an isolated browser with the *thread* that
    /// started it, and a runtime's worker threads come and go.
    pub async fn start<T: Send + 'static>(
        &self,
        start: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Error> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let gone = || Error::internal("the thread that keeps the isolated browser has ended");
        self.keeper
            .0
            .send(Box::new(move || {
                let _ = tx.send(start());
            }))
            .map_err(|_| gone())?;
        rx.await.map_err(|_| gone())
    }
}

/// A thread that starts what it is sent and ends when this is dropped.
#[derive(Debug)]
struct Keeper(mpsc::Sender<Box<dyn FnOnce() + Send>>);

impl Keeper {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn new() -> std::io::Result<Keeper> {
        let (tx, rx) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
        std::thread::Builder::new()
            .name("oxytalon-isolated-browser".into())
            .spawn(move || rx.into_iter().for_each(|start| start()))?;
        Ok(Keeper(tx))
    }
}

/// Whether this machine can isolate `browser`, before anything is started
/// for it. Refusals say what to do.
pub fn check(browser: &Path) -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    return linux::check(browser);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = browser;
        Err(unsupported())
    }
}

/// Build the isolation for one launch. The browser is not started yet.
pub fn prepare(spec: &Spec<'_>) -> Result<Isolation, Error> {
    #[cfg(target_os = "linux")]
    return linux::prepare(spec);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = spec;
        Err(unsupported())
    }
}

#[cfg(not(target_os = "linux"))]
fn unsupported() -> Error {
    Error::invalid(
        "an isolated browser is offered on Linux only: OxyTalon has no tested way to confine a \
         whole Chromium on this system without weakening Chromium's own sandbox. Open hostile \
         targets in a virtual machine instead; docs/FEATURES.md, \"Isolated browser\", says how",
    )
}

/// The inside half of the way to the proxy ([`RELAY_COMMAND`]): listen on
/// `listen`, pass connections to `socket`, run `command` and give its exit
/// code. Blocking.
pub fn relay(listen: SocketAddr, socket: &Path, command: &[OsString]) -> Result<i32, Error> {
    #[cfg(target_os = "linux")]
    return linux::relay(listen, socket, command);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (listen, socket, command);
        Err(unsupported())
    }
}

/// Add what the person can do about it to the error of an isolated browser
/// that did not start.
pub fn explain(e: Error) -> Error {
    #[cfg(target_os = "linux")]
    if let Some(why) = linux::explain(&e.message) {
        return Error::new(e.code, format!("{why}. {}", e.message));
    }
    e
}

/// Refuse extra switches that would take Chromium's own sandbox away.
pub fn check_extra(extra: &[OsString]) -> Result<(), Error> {
    for a in extra {
        let a = a.to_string_lossy();
        let name = a.split('=').next().unwrap_or("").to_ascii_lowercase();
        if name.contains("sandbox") || WEAKENING.contains(&name.as_str()) {
            return Err(Error::invalid(format!(
                "browser argument {name} weakens the browser's own sandbox, which an isolated \
                 browser keeps"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switches_that_weaken_the_sandbox_are_refused() {
        for bad in [
            "--no-sandbox",
            "--NO-SANDBOX",
            "--disable-seccomp-filter-sandbox",
            "--disable-setuid-sandbox",
            "--single-process",
            "--no-zygote",
            "--renderer-cmd-prefix=/bin/sh",
        ] {
            assert!(check_extra(&[bad.into()]).is_err(), "{bad}");
        }
        check_extra(&["--headless".into(), "--window-size=800,600".into()]).unwrap();
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn without_a_wall_nothing_is_built() {
        let b = Path::new("browser");
        assert!(check(b).is_err());
        let spec = Spec {
            browser: b,
            profile: b,
            proxy: ([127, 0, 0, 1], 1).into(),
            headless: true,
            helper: Some(b),
        };
        assert!(prepare(&spec).is_err());
    }
}
