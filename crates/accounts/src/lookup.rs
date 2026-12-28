//! What the operating system knows an account by.

use oxytalon_model::{Error, ErrorCode};

/// The account that needs no permission to do anything.
#[cfg(unix)]
pub const ADMIN_ID: &str = "0";
#[cfg(windows)]
pub const ADMIN_ID: &str = "S-1-5-18";

/// Windows account names have no case and may leave the computer out.
pub fn same_name(stored: &str, given: &str) -> bool {
    if cfg!(windows) {
        let short = stored.rsplit('\\').next().unwrap_or(stored);
        stored.eq_ignore_ascii_case(given) || short.eq_ignore_ascii_case(given)
    } else {
        stored == given
    }
}

/// The id and full name of an account of this machine: a user id on Unix, a
/// SID on Windows.
pub fn lookup(account: &str) -> Result<(String, String), Error> {
    if account.is_empty() || account.len() > 256 || account.chars().any(char::is_control) {
        return Err(Error::invalid(
            "give the name of an account of this machine",
        ));
    }
    find(account)
}

fn none(what: &str) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("this machine has no account {what}"),
    )
}

/// The id of the account this process runs as.
#[cfg(unix)]
pub fn own_id() -> Result<String, Error> {
    id_of(None)
}

#[cfg(windows)]
pub fn own_id() -> Result<String, Error> {
    oxytalon_winsec::current_user_sid().map_err(|e| Error::internal(format!("own account: {e}")))
}

#[cfg(unix)]
fn find(account: &str) -> Result<(String, String), Error> {
    // `id` also takes a number; the list should show a name. `sudo -u` reads
    // `#0` as one.
    if account.starts_with(['+', '#', '-']) || account.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::invalid("give the account's name, not its number"));
    }
    Ok((id_of(Some(account))?, account.to_string()))
}

/// `id -u`: the system's own lookup, whatever it reads its accounts from.
#[cfg(unix)]
fn id_of(account: Option<&str>) -> Result<String, Error> {
    const ID: &str = "/usr/bin/id";
    let program = if std::path::Path::new(ID).exists() {
        ID
    } else {
        "id"
    };
    let mut cmd = std::process::Command::new(program);
    cmd.arg("-u");
    if let Some(a) = account {
        cmd.args(["--", a]);
    }
    let out = cmd
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| Error::internal(format!("{program}: {e}")))?;
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || id.parse::<u32>().is_err() {
        return Err(none(account.unwrap_or("of its own")));
    }
    Ok(id)
}

#[cfg(windows)]
fn find(account: &str) -> Result<(String, String), Error> {
    oxytalon_winsec::user_account(account).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidInput {
            Error::invalid(e.to_string())
        } else {
            none(&format!("{account} ({e})"))
        }
    })
}
