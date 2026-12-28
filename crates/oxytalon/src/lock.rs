//! `oxytalon lock`, and where the passphrase comes from: typed at the
//! terminal when a command needs it, or the first line of standard input
//! with `--passphrase-stdin`. Never an argument or an environment variable:
//! other programs can read those.

use std::io::IsTerminal;
use std::sync::{Mutex, OnceLock};

use clap::Subcommand;
use oxytalon_api::{Client, Keys, pb};
use oxytalon_model::Error;

use crate::{Output, st};

#[derive(Subcommand)]
pub(crate) enum LockCmd {
    /// Whether the lock is on, and anything wrong with it.
    Status,
    /// Set a passphrase (at least 12 characters) for every project of your
    /// account on this computer. From then on, a command that changes or
    /// sends something asks for it, and a call without it counts as an
    /// agent's: an AI with a shell in your account can no longer approve its
    /// own actions by running `oxytalon` itself.
    Set,
    /// Set another passphrase (with --passphrase-stdin: the one it has now on
    /// the first line, the new one on the second).
    Change,
    /// Take the lock off.
    Remove,
    /// Stop showing that the lock went missing.
    Dismiss,
}

/// A client with a passphrase from standard input tries it once; a person
/// may mistype.
const TRIES: u32 = 3;

enum Source {
    Terminal,
    /// Taken by the first question.
    Stdin(Mutex<Option<String>>),
    Nowhere,
}

static SOURCE: OnceLock<Source> = OnceLock::new();
static KEYS: OnceLock<Keys> = OnceLock::new();

/// Decide how this process gets the passphrase. Before any connection.
pub(crate) fn init(from_stdin: bool, mcp: bool) -> Result<(), Error> {
    if mcp && from_stdin {
        return Err(Error::invalid(
            "--passphrase-stdin is not for mcp: an AI never acts with your passphrase",
        ));
    }
    let source = if from_stdin {
        Source::Stdin(Mutex::new(Some(stdin_line()?)))
    } else if !mcp && std::io::stdin().is_terminal() {
        Source::Terminal
    } else {
        Source::Nowhere
    };
    let keys = match source {
        // Its sends and changes follow the agent policy.
        Source::Nowhere => Keys::default(),
        _ => Keys::asking(Box::new(ask)),
    };
    let _ = SOURCE.set(source);
    let _ = KEYS.set(keys);
    Ok(())
}

/// For `browser --hold`: go on with the token of the command that started
/// this one, from the first line of standard input.
pub(crate) fn init_with_token() -> Result<(), Error> {
    let keys = Keys::default();
    keys.set_token(Some(&stdin_line()?));
    let _ = SOURCE.set(Source::Nowhere);
    let _ = KEYS.set(keys);
    Ok(())
}

pub(crate) fn keys() -> Keys {
    KEYS.get().cloned().unwrap_or_default()
}

/// A line without its end. The rest of standard input stays for the command.
pub(crate) fn stdin_line() -> Result<String, Error> {
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| Error::invalid(format!("cannot read standard input: {e}")))?;
    if line.is_empty() {
        return Err(Error::invalid("nothing on standard input"));
    }
    let end = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(end);
    Ok(line)
}

/// The [`oxytalon_api::Asker`] of this process.
fn ask(again: bool) -> Option<String> {
    /// Tries left for this command; none once the person gave up.
    static LEFT: Mutex<u32> = Mutex::new(TRIES);
    if again {
        eprintln!("wrong passphrase");
    }
    let mut left = LEFT.lock().ok()?;
    *left = left.checked_sub(1)?;
    let typed = match SOURCE.get()? {
        Source::Terminal => hidden("OxyTalon passphrase: ").ok(),
        Source::Stdin(line) => line.lock().ok()?.take(),
        Source::Nowhere => None,
    };
    if typed.is_none() {
        *left = 0;
    }
    typed
}

/// A passphrase that the command itself needs.
pub(crate) fn given(prompt: &str) -> Result<String, Error> {
    match SOURCE.get() {
        Some(Source::Terminal) => {
            hidden(prompt).map_err(|e| Error::invalid(format!("no passphrase was typed: {e}")))
        }
        Some(Source::Stdin(line)) => match line.lock().unwrap_or_else(|p| p.into_inner()).take() {
            Some(l) => Ok(l),
            None => stdin_line(),
        },
        _ => Err(Error::invalid(
            "run this in a terminal, or give the passphrase on standard input with \
             --passphrase-stdin",
        )),
    }
}

/// A new passphrase; typed twice, since nobody sees it.
pub(crate) fn new_passphrase() -> Result<String, Error> {
    let first = given("New passphrase (at least 12 characters): ")?;
    if matches!(SOURCE.get(), Some(Source::Terminal)) && given("The same again: ")? != first {
        return Err(Error::invalid(
            "the two passphrases differ; nothing was changed",
        ));
    }
    Ok(first)
}

pub(crate) async fn lock(cmd: LockCmd, c: &mut Client, out: &Output) -> Result<(), Error> {
    match cmd {
        LockCmd::Status => {
            let s = state(c, false).await?;
            out.ok(&s, || human(&s));
        }
        LockCmd::Set => {
            if state(c, false).await?.on {
                return Err(Error::new(
                    oxytalon_model::ErrorCode::Conflict,
                    "a passphrase is set already; `oxytalon lock change` sets another one",
                ));
            }
            let passphrase = new_passphrase()?;
            set(c, None, passphrase).await?;
            let s = state(c, false).await?;
            out.ok(&s, || {
                format!(
                    "the lock is on, for every project of your account on this computer\n\
                     kept in {}\n\
                     commands that change or send something now ask for the passphrase, \
                     and so does the desktop app",
                    s.file
                )
            });
        }
        LockCmd::Change => {
            let current = given("Passphrase it has now: ")?;
            let passphrase = new_passphrase()?;
            set(c, Some(current), passphrase).await?;
            let s = state(c, false).await?;
            out.ok(&s, || "the passphrase was changed".into());
        }
        LockCmd::Remove => {
            let current = given("OxyTalon passphrase: ")?;
            c.remove_lock(pb::RemoveLockRequest { current })
                .await
                .map_err(st)?;
            let s = state(c, false).await?;
            out.ok(&s, || {
                "the lock is off: every program of your account can act as you again".into()
            });
        }
        LockCmd::Dismiss => {
            c.dismiss_lock_notice(pb::DismissLockNoticeRequest {})
                .await
                .map_err(st)?;
            let s = state(c, false).await?;
            out.ok(&s, || human(&s));
        }
    }
    Ok(())
}

async fn set(c: &mut Client, current: Option<String>, passphrase: String) -> Result<(), Error> {
    let r = c
        .set_lock(pb::SetLockRequest {
            current,
            passphrase,
        })
        .await
        .map_err(st)?;
    keys().set_token(Some(&r.into_inner().token));
    Ok(())
}

/// With `require`, ask for the passphrase now if it is needed at all.
pub(crate) async fn state(c: &mut Client, require: bool) -> Result<pb::LockState, Error> {
    Ok(c.lock_status(pb::LockStatusRequest { require })
        .await
        .map_err(st)?
        .into_inner())
}

/// What the owner should know about the lock now, if anything.
pub(crate) fn warnings(s: &pb::LockState) -> Vec<&str> {
    [s.problem.as_str(), s.notice.as_str()]
        .into_iter()
        .filter(|w| !w.is_empty())
        .collect()
}

/// One line of `status`.
pub(crate) fn summary(s: &pb::LockState) -> String {
    let mut text = if s.on {
        "on: calls without your passphrase count as an agent's".to_string()
    } else {
        "off (`oxytalon lock set` keeps an AI with a shell from acting as you)".to_string()
    };
    for w in warnings(s) {
        text.push_str("\n            WARNING: ");
        text.push_str(w);
    }
    text
}

fn human(s: &pb::LockState) -> String {
    let mut text = format!("lock  {}", summary(s));
    if s.on {
        text.push_str(&format!("\nkept in {}", s.file));
    }
    if !s.notice.is_empty() {
        text.push_str("\n`oxytalon lock dismiss` stops showing this");
    }
    text
}

/// How often a long-running command shows that it still runs, so that its
/// token does not go stale (`oxytalon_core::lock::TOKEN_IDLE`).
const KEEP: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Keep this process's token working while it runs.
pub(crate) fn keep_alive(c: &Client) {
    let mut c = c.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(KEEP).await;
            if keys().token().is_some() {
                let _ = state(&mut c, false).await;
            }
        }
    });
}

/// Ask on the terminal without showing what is typed.
#[cfg(unix)]
pub(crate) fn hidden(prompt: &str) -> std::io::Result<String> {
    use std::fs::File;
    use std::io::{Error, ErrorKind, Read, Write};
    use std::process::{Command, Stdio};

    fn stty(tty: &File, args: &[&str]) -> std::io::Result<String> {
        let r = Command::new("stty")
            .args(args)
            .stdin(tty.try_clone()?)
            .stderr(Stdio::null())
            .output()?;
        if !r.status.success() {
            return Err(Error::other("stty cannot hide what you type"));
        }
        Ok(String::from_utf8_lossy(&r.stdout).trim().to_string())
    }
    /// Puts the terminal back, whatever happens.
    struct Restore<'a>(&'a File, String);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = stty(self.0, &[&self.1]);
        }
    }

    // Not standard output: that may be a file or a pipe.
    let mut tty = File::options().read(true).write(true).open("/dev/tty")?;
    let source = tty.try_clone()?;
    let _restore = Restore(&source, stty(&tty, &["-g"])?);
    // Without signals too, so that Ctrl-C ends here and the terminal is put
    // back.
    stty(
        &tty,
        &["-echo", "-icanon", "-isig", "min", "1", "time", "0"],
    )?;
    tty.write_all(prompt.as_bytes())?;
    let mut line = Vec::new();
    let mut byte = [0];
    let done = loop {
        if (&source).read(&mut byte)? == 0 {
            break Err(ErrorKind::UnexpectedEof.into());
        }
        match typed(&mut line, byte[0]) {
            Typed::More => {}
            Typed::Done => break Ok(()),
            Typed::Cancelled => break Err(Error::from(ErrorKind::Interrupted)),
        }
    };
    tty.write_all(b"\n")?;
    done?;
    String::from_utf8(line).map_err(|_| ErrorKind::InvalidData.into())
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum Typed {
    More,
    Done,
    Cancelled,
}

/// The line editing that the terminal does not do while echo is off.
#[cfg(unix)]
fn typed(line: &mut Vec<u8>, b: u8) -> Typed {
    match b {
        b'\r' | b'\n' => return Typed::Done,
        // Ctrl-C, Ctrl-\, and Ctrl-D on an empty line.
        3 | 28 => return Typed::Cancelled,
        4 if line.is_empty() => return Typed::Cancelled,
        4 => return Typed::Done,
        8 | 127 => {
            // One character, however many bytes it has.
            while line.pop().is_some_and(|b| b & 0xc0 == 0x80) {}
        }
        // Ctrl-U.
        21 => line.clear(),
        _ => line.push(b),
    }
    Typed::More
}

#[cfg(windows)]
pub(crate) fn hidden(prompt: &str) -> std::io::Result<String> {
    let _quiet = oxytalon_winsec::hide_typing()?;
    eprint!("{prompt}");
    let mut line = String::new();
    let n = std::io::stdin().read_line(&mut line)?;
    eprintln!();
    if n == 0 {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    let end = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(end);
    Ok(line)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn line(bytes: &[u8]) -> (Vec<u8>, Typed) {
        let mut l = Vec::new();
        for b in bytes {
            let t = typed(&mut l, *b);
            if t != Typed::More {
                return (l, t);
            }
        }
        (l, Typed::More)
    }

    #[test]
    fn typing_can_be_corrected_and_cancelled() {
        assert_eq!(line(b"ab\x7fc\n"), (b"ac".to_vec(), Typed::Done));
        assert_eq!(line("aé\x7f\r".as_bytes()), (b"a".to_vec(), Typed::Done));
        assert_eq!(line(b"\x7fabc\x15x\x04"), (b"x".to_vec(), Typed::Done));
        assert_eq!(line(b"ab\x03").1, Typed::Cancelled);
        assert_eq!(line(b"\x04").1, Typed::Cancelled);
    }
}
