//! Starting the browser process.
//!
//! The browser never gets this process's stdout or stderr: they may be pipes
//! (`$out = oxytalon browser`, an agent capturing output), and a browser
//! holding a pipe open makes its reader wait until the browser exits.
//! On Unix, std closes every descriptor but the three it sets up, so null
//! stdio is enough. On Windows, std's `CreateProcess` passes every
//! inheritable handle (pipes included, whatever stdio is set to), and
//! turning that off needs `unsafe` or an unstable API. A browser that
//! outlives this process is therefore started through `ShellExecuteEx`
//! (PowerShell's `Start-Process -Verb Open`), which creates it without
//! inherited handles.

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
    cmd.stdin(Stdio::null())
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
        let pid = shell_execute(browser, args)?;
        Ok(Spawned { pid, child: None })
    }
}

/// The PowerShell command that starts `browser` with `args` through
/// `ShellExecuteEx` and prints its process id.
pub fn shell_execute_script(browser: &Path, args: &[OsString]) -> String {
    use crate::args::{quote_powershell, quote_windows};
    let line: Vec<String> = args
        .iter()
        .map(|a| quote_windows(&a.to_string_lossy()))
        .collect();
    format!(
        "$ErrorActionPreference = 'Stop'; \
         $p = Start-Process -FilePath {} -ArgumentList {} -Verb Open -PassThru; \
         [Console]::Out.Write($p.Id)",
        quote_powershell(&browser.to_string_lossy()),
        quote_powershell(&line.join(" ")),
    )
}

/// PowerShell's `-EncodedCommand`: base64 of the UTF-16LE script, so no
/// command-line quoting applies to the script itself.
pub fn encode_powershell(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    crate::base64(&bytes)
}

#[cfg(windows)]
fn shell_execute(browser: &Path, args: &[OsString]) -> std::io::Result<u32> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // PowerShell itself inherits this process's handles, but it exits as
    // soon as the browser is started; the browser does not inherit them.
    let out = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
        ])
        .arg(encode_powershell(&shell_execute_script(browser, args)))
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    match stdout.trim().parse::<u32>() {
        Ok(pid) if out.status.success() => Ok(pid),
        _ => Err(std::io::Error::other(format!(
            "could not start the browser through PowerShell: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powershell_script_quotes_everything() {
        let s = shell_execute_script(
            Path::new(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            &[
                r"--user-data-dir=C:\Users\O'Neil Smith\AppData\Local\Temp\oxytalon-browser-1"
                    .into(),
                "--proxy-server=http://127.0.0.1:5000".into(),
                "https://a.test/?q=$(x)".into(),
            ],
        );
        assert!(s.contains(r"-FilePath 'C:\Program Files\Google\Chrome\Application\chrome.exe'"));
        assert!(s.contains(
            r#"-ArgumentList '"--user-data-dir=C:\Users\O''Neil Smith\AppData\Local\Temp\oxytalon-browser-1" --proxy-server=http://127.0.0.1:5000 https://a.test/?q=$(x)'"#
        ));
        assert!(s.contains("-Verb Open -PassThru"));
    }

    #[test]
    fn encoded_command_is_utf16le_base64() {
        // "a" -> 61 00 -> YQA=
        assert_eq!(encode_powershell("a"), "YQA=");
    }
}
