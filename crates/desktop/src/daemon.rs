//! Starting the project's daemon. The app never runs an engine itself: it
//! runs the `oxytalon` CLI (`--project P status`, which starts a daemon when
//! none is running, or `init`) and then connects to the daemon's socket.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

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
    run_cli_with(&cli_binary(), project, args)
}

/// [`run_cli`] with an explicit binary.
///
/// The CLI's stdout and stderr go to temporary files, not pipes. That was
/// needed while the daemon `status` starts inherited the CLI's handles on
/// Windows (a pipe stayed open, and a read blocked, until the daemon
/// exited). The CLI now starts the daemon with an explicit handle list, so
/// pipes would work too; the files are kept because they are harmless and
/// also cover an older `oxytalon` binary found on `PATH`. They live in the
/// system temp directory (never in the project) and are removed afterwards.
/// One code path on every platform.
pub fn run_cli_with(bin: &Path, project: &Path, args: &[&str]) -> Result<(), ApiError> {
    let local = |e: std::io::Error| ApiError::local(format!("temporary file: {e}"));
    let out = TempFile::new("out").map_err(local)?;
    let err = TempFile::new("err").map_err(local)?;
    let mut cmd = Command::new(bin);
    cmd.arg("--json")
        .arg("--project")
        .arg(project)
        .args(args)
        .stdin(Stdio::null())
        .stdout(out.file.try_clone().map_err(local)?)
        .stderr(err.file.try_clone().map_err(local)?);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console window flashing up from a GUI app.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let status = cmd
        .status()
        .map_err(|e| ApiError::local(format!("cannot run {}: {e}", bin.display())))?;
    if status.success() {
        return Ok(());
    }
    let stdout = std::fs::read(&out.path).unwrap_or_default();
    let stderr = std::fs::read(&err.path).unwrap_or_default();
    Err(envelope_error(&stdout).unwrap_or_else(|| {
        ApiError::local(format!(
            "{} {} failed ({status}): {}",
            bin.display(),
            args.join(" "),
            String::from_utf8_lossy(&stderr).trim()
        ))
    }))
}

/// Make a project, encrypted with the cipher named or not at all. Blocking.
pub fn init(bin: &Path, project: &Path, encrypt: Option<&str>) -> Result<(), ApiError> {
    use oxytalon_api::remote::{NO_ENCRYPTION_THERE, init_args, is_before_encryption};
    match run_cli_with(bin, project, &init_args(encrypt)) {
        Err(e) if is_before_encryption(&e.message) => match encrypt {
            None => run_cli_with(bin, project, &["init"]),
            Some(_) => Err(ApiError::local(NO_ENCRYPTION_THERE)),
        },
        r => r,
    }
}

/// A new file in the system temp directory, removed on drop.
struct TempFile {
    path: PathBuf,
    file: std::fs::File,
}

impl TempFile {
    fn new(kind: &str) -> std::io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir();
        loop {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos());
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(
                "oxytalon-desktop-{}-{nanos:x}-{n}.{kind}",
                std::process::id()
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok(TempFile { path, file }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        // On Windows a daemon may still hold an inherited handle; the file
        // is then removed when it closes (std opens with delete sharing).
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The error from the CLI's JSON envelope `{"ok":false,"error":{...}}`.
pub fn envelope_error(stdout: &[u8]) -> Option<ApiError> {
    // The envelope is the last line.
    let text = String::from_utf8_lossy(stdout);
    let line = text.lines().rev().find(|l| !l.trim().is_empty())?;
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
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
        let e = envelope_error(
            b"a log line\n{\"ok\":false,\"error\":{\"code\":\"internal\",\"message\":\"x\"}}\n",
        );
        assert_eq!(e.unwrap().code, "internal");
    }

    #[test]
    fn temp_files_are_unique_and_removed() {
        let a = TempFile::new("out").unwrap();
        let b = TempFile::new("out").unwrap();
        assert_ne!(a.path, b.path);
        assert!(a.path.starts_with(std::env::temp_dir()));
        let p = a.path.clone();
        drop(a);
        assert!(!p.exists());
    }

    #[test]
    fn a_failing_cli_reports_its_envelope_or_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let e = run_cli_with(
            &dir.path().join("no-such-oxytalon"),
            dir.path(),
            &["status"],
        )
        .unwrap_err();
        assert_eq!(e.code, "client");
    }
}
