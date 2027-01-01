//! One server per computer. A daemon holds a lock of the whole machine for as
//! long as it runs, whatever project and account it is for, so clients cannot
//! end up at different servers without anybody noticing.
//!
//! The lock is something the system takes back when the process ends, however
//! it ends: on Linux an abstract Unix socket (no file to clean up; one per
//! network namespace, so a container has its own), on Windows the first
//! instance of a named pipe, elsewhere a locked file in a directory that every
//! account can write. It is no security boundary: any account of the computer
//! can hold it, which only keeps servers from starting.
//!
//! Beside it, a file of the own account says which project the server is for.
//! It is only a hint and counts when that project's server answers, so a file
//! left behind by a crash names nobody. A server of another account is
//! reported without saying where its project is.
//!
//! `--oneshot` and engines embedded in tests serve nobody else and do not take
//! the lock.

use std::path::{Path, PathBuf};
use std::time::Duration;

use oxytalon_model::{Error, ErrorCode};
use serde::{Deserialize, Serialize};

use crate::transport;

/// Set (to anything but `0`), a daemon neither takes nor asks for the lock:
/// for a machine that is meant to serve several projects, such as a team's.
pub const ENV_SEVERAL: &str = "OXYTALON_SEVERAL_SERVERS";
/// Another name for the lock, so that a test does not meet the server of
/// whoever runs it.
const ENV_NAME: &str = "OXYTALON_SERVER_LOCK";

/// How long a starting daemon waits for one that is just ending.
const WAIT: Duration = Duration::from_secs(10);
/// How long the server named in the file may take to accept a connection.
const ANSWER: Duration = Duration::from_secs(2);

/// What the server writes about itself, in the account's own directory.
#[derive(Serialize, Deserialize)]
struct Record {
    project: PathBuf,
    pid: u32,
}

/// Held while the daemon runs.
pub(crate) struct HostLock {
    _held: imp::Held,
}

/// Why the lock was not taken.
enum Refused {
    /// Somebody has it.
    Held,
    Failed(std::io::Error),
}

fn several() -> bool {
    std::env::var_os(ENV_SEVERAL).is_some_and(|v| !v.is_empty() && v != "0")
}

fn name() -> String {
    std::env::var(ENV_NAME)
        .ok()
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .unwrap_or_else(|| "oxytalon-server".into())
}

/// On Windows not below `%APPDATA%`: what a program from the Store (some AI
/// apps are) and the programs it starts write there can end up in a copy that
/// the others do not see.
fn record_file() -> Option<PathBuf> {
    let dir = if cfg!(windows) {
        let home = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty())?;
        PathBuf::from(home).join(".oxytalon")
    } else {
        oxytalon_core::defaults::user_dir()?
    };
    Some(dir.join("server.json"))
}

/// A project's path as people write it: Windows puts `\\?\` before a real path.
pub fn shown(project: &Path) -> String {
    let p = project.display().to_string();
    match p.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => rest.to_string(),
        _ => p,
    }
}

/// The project whose server runs on this computer under this account, when it
/// answers.
pub async fn running() -> Option<PathBuf> {
    if several() {
        return None;
    }
    let file = record_file()?;
    let r: Record = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    let answers = tokio::time::timeout(ANSWER, transport::dial(&r.project)).await;
    matches!(answers, Ok(Ok(_))).then_some(r.project)
}

/// Why no server can start for `project` now: another project's server runs.
/// `None` also when that cannot be told.
pub async fn refusal(project: &Path) -> Option<Error> {
    let other = running().await?;
    let same = std::fs::canonicalize(project).is_ok_and(|p| p == other);
    (!same).then(|| runs_already(&other))
}

/// [`refusal`], and also when the lock is held by a server that is not this
/// account's or does not answer: for after a start that failed.
pub async fn blocked(project: &Path) -> Option<Error> {
    if several() {
        return None;
    }
    if let Some(e) = refusal(project).await {
        return Some(e);
    }
    matches!(imp::take(&name()), Err(Refused::Held)).then(held_elsewhere)
}

fn runs_already(other: &Path) -> Error {
    Error::new(
        ErrorCode::Conflict,
        format!(
            "an OxyTalon server already runs on this computer, for the project {0}, and only one \
             can run at a time. Use that project. Only when nobody works in it any more, stop its \
             server with `oxytalon --project \"{0}\" stop` and try again",
            shown(other)
        ),
    )
}

fn held_elsewhere() -> Error {
    Error::new(
        ErrorCode::Conflict,
        "another OxyTalon server runs on this computer, and only one can run at a time. It is \
         not one of your account that answers: it belongs to another account, or is still \
         starting or ending",
    )
}

/// Take the lock for the daemon of `project` (its real path). `None` when the
/// computer is meant to have several servers.
pub(crate) async fn take(project: &Path) -> Result<Option<HostLock>, Error> {
    if several() {
        return Ok(None);
    }
    let name = name();
    let until = tokio::time::Instant::now() + WAIT;
    loop {
        match imp::take(&name) {
            Ok(held) => {
                write_record(project);
                return Ok(Some(HostLock { _held: held }));
            }
            Err(Refused::Failed(e)) => {
                return Err(Error::internal(format!(
                    "cannot tell whether another OxyTalon server runs on this computer: {e} \
                     (with {ENV_SEVERAL}=1 it is not checked)"
                )));
            }
            Err(Refused::Held) => {}
        }
        match running().await {
            Some(p) if p == project => {
                return Err(Error::new(
                    ErrorCode::Conflict,
                    "this project's server is already running",
                ));
            }
            Some(p) => return Err(runs_already(&p)),
            None if tokio::time::Instant::now() >= until => return Err(held_elsewhere()),
            None => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Say which project the server is for. Without it a refusal only says less.
fn write_record(project: &Path) {
    let Some(file) = record_file() else { return };
    let r = Record {
        project: project.to_path_buf(),
        pid: std::process::id(),
    };
    let written = serde_json::to_vec(&r)
        .map_err(|e| Error::internal(e.to_string()))
        .and_then(|b| oxytalon_core::defaults::write_whole(&file, &b));
    if let Err(e) = written {
        tracing::warn!(error = %e, "cannot note which project this server is for");
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener};

    use super::Refused;

    pub(super) type Held = UnixListener;

    pub(super) fn take(name: &str) -> Result<Held, Refused> {
        SocketAddr::from_abstract_name(name)
            .and_then(|a| UnixListener::bind_addr(&a))
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::AddrInUse => Refused::Held,
                _ => Refused::Failed(e),
            })
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
mod imp {
    use std::fs::{File, OpenOptions, Permissions, TryLockError};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::Refused;

    pub(super) type Held = File;

    /// Every account can make a file there, and nobody else's can be removed.
    const DIR: &str = if cfg!(target_os = "macos") {
        "/Users/Shared"
    } else {
        "/var/tmp"
    };

    pub(super) fn take(name: &str) -> Result<Held, Refused> {
        let path = Path::new(DIR).join(format!(".{name}.lock"));
        let fail = |e: std::io::Error| {
            Refused::Failed(std::io::Error::new(
                e.kind(),
                format!("{}: {e}", path.display()),
            ))
        };
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            // The other accounts must be able to open it, whatever the umask.
            Ok(f) => f
                .set_permissions(Permissions::from_mode(0o644))
                .map_err(fail)?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(fail(e)),
        }
        // A link or a pipe there is somebody else's work.
        if !std::fs::symlink_metadata(&path).map_err(fail)?.is_file() {
            return Err(fail(std::io::Error::other("it is not a file")));
        }
        let file = File::open(&path).map_err(fail)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(Refused::Held),
            Err(TryLockError::Error(e)) => Err(fail(e)),
        }
    }
}

#[cfg(windows)]
mod imp {
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

    use super::Refused;

    pub(super) type Held = NamedPipeServer;

    pub(super) fn take(name: &str) -> Result<Held, Refused> {
        let options = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .clone();
        oxytalon_winsec::create_pipe(&options, &format!(r"\\.\pipe\{name}")).map_err(|e| {
            // What Windows says when the name has an instance already.
            match e.kind() {
                std::io::ErrorKind::PermissionDenied => Refused::Held,
                _ => Refused::Failed(e),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_holder_at_a_time_and_dropping_gives_it_back() {
        let name = format!("oxytalon-test-{}", std::process::id());
        let first = imp::take(&name).ok().expect("free");
        assert!(matches!(imp::take(&name), Err(Refused::Held)));
        drop(first);
        // A program that another test starts at this moment holds it too,
        // until it runs its own code.
        for _ in 0..100 {
            if imp::take(&name).is_ok() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("it was not given back");
    }
}
