//! Starting the project's daemon. The app never runs an engine itself: it
//! runs the `oxytalon` CLI (`--project P status`, which starts a daemon when
//! none is running, or `init`) and then connects to the daemon's socket.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::client::ApiError;

/// The `oxytalon` binary: next to this executable, else found on `PATH`.
/// `OXYTALON_BIN` overrides both.
pub fn cli_binary() -> PathBuf {
    if let Some(p) = std::env::var_os("OXYTALON_BIN").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    let name = format!("oxytalon{}", std::env::consts::EXE_SUFFIX);
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join(&name)))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

/// Run `oxytalon --json --project P <args>` and wait for it. Blocking.
pub fn run_cli(project: &Path, args: &[&str]) -> Result<(), ApiError> {
    let bin = cli_binary();
    let out = Command::new(&bin)
        .arg("--json")
        .arg("--project")
        .arg(project)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| ApiError::local(format!("cannot run {}: {e}", bin.display())))?;
    if out.status.success() {
        return Ok(());
    }
    Err(envelope_error(&out.stdout).unwrap_or_else(|| {
        ApiError::local(format!(
            "{} {} failed ({}): {}",
            bin.display(),
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }))
}

/// The error from the CLI's JSON envelope `{"ok":false,"error":{...}}`.
pub fn envelope_error(stdout: &[u8]) -> Option<ApiError> {
    let v: serde_json::Value = serde_json::from_slice(stdout).ok()?;
    let e = v.get("error")?;
    Some(ApiError {
        code: e.get("code")?.as_str()?.to_string(),
        message: e.get("message")?.as_str()?.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_cli_errors() {
        let e = envelope_error(
            br#"{"ok":false,"error":{"code":"not_found","message":"/x is not an OxyTalon project"}}"#,
        )
        .unwrap();
        assert_eq!(e.code, "not_found");
        assert!(envelope_error(br#"{"ok":true,"data":{}}"#).is_none());
        assert!(envelope_error(b"garbage").is_none());
    }
}
