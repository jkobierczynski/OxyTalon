//! Starting a browser with the DevTools pipe.
//!
//! With `--remote-debugging-pipe` Chromium speaks the protocol over two
//! pipes instead of a TCP port, so no other local process or user can
//! attach to it.
//!
//! - **Unix**: Chromium reads commands on fd 3 and writes replies on fd 4.
//!   std's `Command` cannot place descriptors there without `unsafe`
//!   (`pre_exec`), so the browser is started through `/bin/sh`, which moves
//!   our stdin and stdout pipes to fds 3 and 4 and then `exec`s the browser
//!   with stdin and stdout on `/dev/null`. std closes every other
//!   descriptor in the child.
//! - **Windows**: two anonymous pipes whose browser ends are inherited
//!   through `oxytalon_winsec::spawn_with_handles` (an explicit handle list,
//!   so nothing else of this process is inherited) and named with
//!   `--remote-debugging-io-pipes=<read>,<write>`.
//!
//! The browser's stderr is drained by a thread that keeps its last bytes,
//! for the message when it fails to start.

use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Bytes of the browser's stderr kept.
const STDERR_TAIL: usize = 8 << 10;

pub(crate) struct Process {
    pub(crate) pid: u32,
    #[cfg(unix)]
    child: Option<std::process::Child>,
    stderr: Arc<Mutex<Vec<u8>>>,
}

pub(crate) type Pipes = (Box<dyn Read + Send>, Box<dyn std::io::Write + Send>);

fn drain_stderr(mut r: impl Read + Send + 'static) -> Arc<Mutex<Vec<u8>>> {
    let tail = Arc::new(Mutex::new(Vec::new()));
    let t = Arc::clone(&tail);
    let _ = std::thread::Builder::new()
        .name("oxytalon-cdp-stderr".into())
        .spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let mut t = t.lock().unwrap_or_else(|p| p.into_inner());
                t.extend_from_slice(&buf[..n]);
                if t.len() > STDERR_TAIL {
                    let cut = t.len() - STDERR_TAIL;
                    t.drain(..cut);
                }
            }
        });
    tail
}

/// The shell script that moves the pipes to fds 3 and 4.
#[cfg(unix)]
pub(crate) const TRAMPOLINE: &str = r#"exec "$0" "$@" 3<&0 4>&1 0</dev/null 1>/dev/null"#;

#[cfg(unix)]
pub(crate) fn spawn(browser: &Path, args: Vec<OsString>) -> std::io::Result<(Process, Pipes)> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(TRAMPOLINE)
        .arg(browser)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child.stdin.take().expect("piped stdin");
    let read = child.stdout.take().expect("piped stdout");
    let stderr = drain_stderr(child.stderr.take().expect("piped stderr"));
    Ok((
        Process {
            pid: child.id(),
            child: Some(child),
            stderr,
        },
        (Box::new(read), Box::new(write)),
    ))
}

#[cfg(windows)]
pub(crate) fn spawn(browser: &Path, args: Vec<OsString>) -> std::io::Result<(Process, Pipes)> {
    use std::os::windows::io::AsHandle;
    // Browser reads commands from `cmd_r`, we write them to `cmd_w`; the
    // browser writes replies to `rep_w`, we read them from `rep_r`.
    let (cmd_r, cmd_w) = std::io::pipe()?;
    let (rep_r, rep_w) = std::io::pipe()?;
    let (err_r, err_w) = std::io::pipe()?;
    let null = std::fs::File::open("NUL")?;
    let pid = oxytalon_winsec::spawn_with_handles(
        browser,
        |h| {
            let mut a = args;
            a.push(format!("--remote-debugging-io-pipes={},{}", h[0], h[1]).into());
            a
        },
        [null.as_handle(), null.as_handle(), err_w.as_handle()],
        &[cmd_r.as_handle(), rep_w.as_handle()],
        oxytalon_winsec::CREATE_NO_WINDOW,
    )?;
    // Only the browser holds its ends now, so its exit gives us EOF.
    drop((cmd_r, rep_w, err_w));
    let stderr = drain_stderr(err_r);
    Ok((Process { pid, stderr }, (Box::new(rep_r), Box::new(cmd_w))))
}

impl Process {
    /// The browser's last stderr output, for error messages.
    pub(crate) fn stderr_tail(&self) -> String {
        let t = self.stderr.lock().unwrap_or_else(|p| p.into_inner());
        String::from_utf8_lossy(&t).trim().to_string()
    }

    /// The browser's exit code if it has exited: `Some(None)` when it has
    /// none (killed). Unix only; on Windows this is not known, so always
    /// `None`, and callers go by the pipe closing.
    pub(crate) fn try_exit(&mut self) -> Option<Option<i32>> {
        #[cfg(unix)]
        {
            match self.child.as_mut() {
                Some(c) => c.try_wait().ok().flatten().map(|s| s.code()),
                None => Some(None),
            }
        }
        #[cfg(windows)]
        {
            None
        }
    }

    /// Stop the browser and its helper processes.
    pub(crate) fn kill(&mut self) {
        #[cfg(unix)]
        if let Some(mut c) = self.child.take() {
            if !matches!(c.try_wait(), Ok(Some(_))) {
                // The shell has exec'd the browser: this pid is the browser.
                let _ = c.kill();
            }
            let _ = c.wait();
        }
        #[cfg(windows)]
        {
            use std::process::{Command, Stdio};
            let _ = Command::new("taskkill")
                .args(["/F", "/T", "/PID", &self.pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}
