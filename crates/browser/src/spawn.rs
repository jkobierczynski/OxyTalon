//! Starting the browser process.
//!
//! The browser never gets this process's stdout or stderr: they may be pipes
//! (`$out = oxytalon browser`, an agent capturing output), and a browser
//! holding a pipe open makes its reader wait until the browser exits.
//! On Unix, std closes every descriptor but the three it sets up, so null
//! stdio is enough. On Windows, std's `CreateProcess` passes every
//! inheritable handle (pipes included, whatever stdio is set to), so a
//! browser that outlives this process is started with
//! `oxytalon_winsec::spawn_detached`, which passes only its (null) stdio.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Child, Command, Stdio};

/// A started browser.
pub struct Spawned {
    pub pid: u32,
    /// The process, when it is our child (always except a detached start on
    /// Windows).
    child: Option<Child>,
}

impl Spawned {
    /// Wait for the browser to exit. Returns its exit code, if it has one.
    pub fn wait(mut self) -> std::io::Result<Option<i32>> {
        match self.child.take() {
            Some(mut c) => Ok(c.wait()?.code()),
            None => Err(std::io::Error::other(
                "the browser was started detached; it cannot be waited for",
            )),
        }
    }

    /// Stop the browser (used when the launch cannot be recorded).
    pub fn kill(&mut self) {
        match self.child.as_mut() {
            Some(c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            None => kill_pid(self.pid),
        }
    }
}

fn quiet(cmd: &mut Command) -> &mut Command {
    oxytalon_cdp::no_window(cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
}

/// Start the browser as a child of this process, to be waited for.
pub fn spawn(browser: &Path, args: &[OsString]) -> std::io::Result<Spawned> {
    let child = quiet(Command::new(browser).args(args)).spawn()?;
    Ok(Spawned {
        pid: child.id(),
        child: Some(child),
    })
}

/// Start the browser so that it outlives this process and holds none of its
/// handles.
pub fn spawn_detached(browser: &Path, args: &[OsString]) -> std::io::Result<Spawned> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let child = quiet(Command::new(browser).args(args))
            // Its own process group: Ctrl-C in this terminal does not reach it.
            .process_group(0)
            .spawn()?;
        Ok(Spawned {
            pid: child.id(),
            child: Some(child),
        })
    }
    #[cfg(windows)]
    {
        let pid = spawn_without_handles(browser, args)?;
        Ok(Spawned { pid, child: None })
    }
}

#[cfg(windows)]
fn spawn_without_handles(browser: &Path, args: &[OsString]) -> std::io::Result<u32> {
    use oxytalon_winsec::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
    let null = std::fs::File::open("NUL")?;
    let args: Vec<&std::ffi::OsStr> = args.iter().map(OsString::as_os_str).collect();
    // Its own process group: Ctrl-C in this console does not reach it.
    oxytalon_winsec::spawn_detached(
        browser,
        &args,
        &null,
        &null,
        &null,
        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
    )
}

/// Stop a process that is not our child, and its children.
fn kill_pid(pid: u32) {
    let mut cmd = if cfg!(windows) {
        let mut c = Command::new("taskkill");
        c.args(["/F", "/T", "/PID", &pid.to_string()]);
        c
    } else {
        let mut c = Command::new("kill");
        c.args(["-KILL", &pid.to_string()]);
        c
    };
    let _ = quiet(&mut cmd).status();
}
