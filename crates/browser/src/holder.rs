//! A linked browser that outlives the client that opened it.
//!
//! A browser on a DevTools pipe exits when the pipe closes, so somebody has
//! to hold it. That is a second `oxytalon browser` process (the hidden
//! `--hold` switch), started here detached: it opens the browser, prints one
//! line of JSON (the launch, or why there is none), keeps the link, and
//! prints a second line with how the browser ended once it has.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;

use oxytalon_model::{Error, ErrorCode};
use serde_json::Value;

use crate::{Exited, Launched, Options};

/// A line longer than this is no answer of a holder.
const MAX_LINE: u64 = 1 << 20;

/// Why there is no holder.
#[derive(Debug)]
pub enum HoldError {
    /// The browser could not be opened; the reason is the holder's own.
    Refused(Error),
    /// The program did not start or did not answer as a holder does (an
    /// `oxytalon` from before the browser link, for example).
    NoHolder(String),
}

impl From<HoldError> for Error {
    fn from(e: HoldError) -> Self {
        match e {
            HoldError::Refused(e) => e,
            HoldError::NoHolder(why) => Error::internal(why),
        }
    }
}

/// A process holding a linked browser.
#[derive(Debug)]
pub struct Holder {
    launched: Launched,
    out: BufReader<std::io::PipeReader>,
    #[cfg(unix)]
    child: std::process::Child,
}

impl Holder {
    /// Have the `oxytalon` binary `program` open and hold a linked browser
    /// for the local project `project`, whose daemon runs. Blocking, until
    /// the browser is linked. `unlock` is the caller's token when the
    /// project has a passphrase; it goes over a pipe, never on the command
    /// line.
    pub fn open(
        program: &Path,
        project: &Path,
        opts: &Options,
        unlock: Option<&str>,
    ) -> Result<Holder, HoldError> {
        let mut args = command_line(project, opts);
        if unlock.is_some() {
            args.push("--unlock-stdin".into());
        }
        let holder = Holder::start(program, &args, unlock)?;
        if opts.isolated && holder.launched.isolation.is_none() {
            // Not wanted, whatever program that was.
            #[cfg(unix)]
            {
                let mut child = holder.child;
                let _ = child.kill();
                let _ = child.wait();
            }
            return Err(HoldError::Refused(Error::internal(format!(
                "{} did not say that the browser is isolated",
                program.display()
            ))));
        }
        Ok(holder)
    }

    /// Run `program args` detached, with the line `input` on its standard input, and
    /// read what it launched.
    fn start(program: &Path, args: &[OsString], input: Option<&str>) -> Result<Holder, HoldError> {
        let none = |e: std::io::Error| {
            HoldError::NoHolder(format!("cannot run {}: {e}", program.display()))
        };
        let (read, write) = std::io::pipe().map_err(none)?;
        let input = match input {
            None => None,
            Some(text) => {
                let (given, mut give) = std::io::pipe().map_err(none)?;
                // A token fits in any pipe's buffer.
                writeln!(give, "{text}").map_err(none)?;
                Some(given)
            }
        };
        #[cfg(unix)]
        let mut child = {
            use std::os::unix::process::CommandExt;
            use std::process::{Command, Stdio};
            Command::new(program)
                .args(args)
                .stdin(input.map_or_else(Stdio::null, Stdio::from))
                .stdout(write)
                .stderr(Stdio::null())
                // Its own process group: Ctrl-C in this terminal does not
                // reach it.
                .process_group(0)
                .spawn()
                .map_err(none)?
        };
        #[cfg(windows)]
        {
            use oxytalon_winsec::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
            use std::fs::File;
            let null = File::open("NUL").map_err(none)?;
            let write = File::from(std::os::windows::io::OwnedHandle::from(write));
            let input = match input {
                Some(p) => File::from(std::os::windows::io::OwnedHandle::from(p)),
                None => File::open("NUL").map_err(none)?,
            };
            let args: Vec<&std::ffi::OsStr> = args.iter().map(OsString::as_os_str).collect();
            oxytalon_winsec::spawn_detached(
                program,
                &args,
                &input,
                &write,
                &null,
                DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            )
            .map_err(none)?;
        }
        let mut out = BufReader::new(read);
        match line(&mut out).as_ref().map(launch_of) {
            Some(Ok(launched)) => Ok(Holder {
                launched,
                out,
                #[cfg(unix)]
                child,
            }),
            other => {
                #[cfg(unix)]
                {
                    // It answered with an error, or not as a holder: over
                    // either way.
                    let _ = child.kill();
                    let _ = child.wait();
                }
                Err(match other {
                    Some(Err(Some(e))) => HoldError::Refused(e),
                    _ => HoldError::NoHolder(format!(
                        "{} did not open a linked browser",
                        program.display()
                    )),
                })
            }
        }
    }

    pub fn launched(&self) -> &Launched {
        &self.launched
    }

    /// Wait for the browser to exit. Blocking.
    pub fn wait(mut self) -> Result<Exited, Error> {
        let last = line(&mut self.out);
        // The holder still looks after the profile for a while, which is
        // nothing to wait for; it is only reaped.
        #[cfg(unix)]
        std::thread::spawn(move || self.child.wait());
        last.and_then(|v| serde_json::from_value(v["data"]["exited"].clone()).ok())
            .ok_or_else(|| {
                Error::internal(
                    "the process holding the browser's link ended early; \
                     the browser closed with it",
                )
            })
    }
}

/// The arguments of the `oxytalon` that holds the browser.
fn command_line(project: &Path, opts: &Options) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["--json", "--no-start", "--project"]
        .map(OsString::from)
        .into();
    args.push(project.into());
    args.push("browser".into());
    args.push("--hold".into());
    if let Some(b) = &opts.browser {
        args.push("--browser".into());
        args.push(b.into());
    }
    if let Some(u) = &opts.url {
        args.push(format!("--url={u}").into());
    }
    if opts.isolated {
        args.push("--isolated".into());
    }
    for a in &opts.extra_args {
        let mut arg = OsString::from("--browser-arg=");
        arg.push(a);
        args.push(arg);
    }
    args
}

/// The next line, as JSON.
fn line(out: &mut impl BufRead) -> Option<Value> {
    let mut text = String::new();
    out.take(MAX_LINE).read_line(&mut text).ok()?;
    serde_json::from_str(&text).ok()
}

/// The launch in a holder's first line, or the error it gave instead.
fn launch_of(v: &Value) -> Result<Launched, Option<Error>> {
    if let Ok(l) = serde_json::from_value(v["data"]["launched"].clone()) {
        return Ok(l);
    }
    let e = &v["error"];
    let message = e["message"].as_str().ok_or(None)?;
    let code: ErrorCode = serde_json::from_value(e["code"].clone()).map_err(|_| None)?;
    // A command line this program does not know is an older version's
    // refusal of `--hold`, not a reason the browser cannot open.
    if code == ErrorCode::InvalidArgument && message.contains("--hold") {
        return Err(None);
    }
    Err(Some(Error::new(code, message)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_command_line_carries_the_options() {
        let args = command_line(
            Path::new("/p q"),
            &Options {
                browser: Some("/b".into()),
                url: Some("-x".into()),
                extra_args: vec!["--lang=nl".into()],
                isolated: true,
                ..Default::default()
            },
        );
        assert_eq!(
            args,
            [
                "--json",
                "--no-start",
                "--project",
                "/p q",
                "browser",
                "--hold",
                "--browser",
                "/b",
                "--url=-x",
                "--isolated",
                "--browser-arg=--lang=nl",
            ]
        );
    }

    #[test]
    fn a_first_line_is_a_launch_a_reason_or_no_holder() {
        let refused = json!({ "ok": false,
            "error": { "code": "not_found", "message": "no browser" } });
        let e = launch_of(&refused).unwrap_err().unwrap();
        assert_eq!(e.code, ErrorCode::NotFound);
        assert_eq!(e.message, "no browser");
        for other in [
            json!({ "ok": false, "error": { "code": "invalid_argument",
                "message": "error: unexpected argument '--hold' found" } }),
            json!({ "ok": true, "data": {} }),
            json!({ "ok": false, "error": { "code": "no such code", "message": "x" } }),
            json!(null),
        ] {
            assert!(launch_of(&other).unwrap_err().is_none(), "{other}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_is_no_holder_is_told_apart() {
        let sh =
            |script: &str| Holder::start(Path::new("/bin/sh"), &["-c".into(), script.into()], None);
        for script in [
            "exit 2",
            "echo hello; sleep 60",
            "head -c 2000000 /dev/zero",
        ] {
            let started = std::time::Instant::now();
            assert!(
                matches!(sh(script), Err(HoldError::NoHolder(_))),
                "{script}"
            );
            assert!(started.elapsed().as_secs() < 30, "{script}");
        }
        assert!(matches!(
            Holder::start(Path::new("/no/such/oxytalon"), &[], None),
            Err(HoldError::NoHolder(_))
        ));
        let refused = r#"echo '{"ok":false,"error":{"code":"conflict","message":"no"}}'"#;
        assert!(matches!(sh(refused), Err(HoldError::Refused(e)) if e.code == ErrorCode::Conflict));
    }
}
