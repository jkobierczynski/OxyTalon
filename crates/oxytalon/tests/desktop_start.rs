//! The desktop app starts a daemon by running this binary (`oxytalon
//! status`). Regression test for a hang on Windows, from when the daemon
//! inherited the CLI's handles (if the app gave the CLI pipes, waiting for
//! its output lasted until the daemon exited; `cli.rs` now tests the CLI
//! with pipes). `run_cli` must return promptly with the daemon running, on
//! every platform.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use oxytalon_desktop::daemon::run_cli_with;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oxytalon"))
}

/// A short temporary directory (Unix socket paths are limited).
fn tempdir() -> tempfile::TempDir {
    if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap()
}

struct StopOnDrop(PathBuf);
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        let _ = run_cli_with(&bin(), &self.0, &["stop"]);
    }
}

fn running(p: &Path) -> bool {
    run_cli_with(&bin(), p, &["--no-start", "status"]).is_ok()
}

#[test]
fn desktop_run_cli_starts_the_daemon_without_hanging() {
    let dir = tempdir();
    let p = dir.path().join("p");
    std::fs::create_dir_all(&p).unwrap();
    run_cli_with(&bin(), &p, &["init"]).expect("init");
    assert!(!running(&p));
    let _stop = StopOnDrop(p.clone());

    let (tx, rx) = mpsc::channel();
    let pp = p.clone();
    let started = Instant::now();
    std::thread::spawn(move || {
        let _ = tx.send(run_cli_with(&bin(), &pp, &["status"]));
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(r) => r.expect("status"),
        // `_stop` stops the daemon, which also releases a hung call.
        Err(_) => panic!(
            "run_cli(status) did not return within 20 s: the CLI's output is tied to the daemon"
        ),
    }
    eprintln!("status returned after {:?}", started.elapsed());
    assert!(running(&p), "the daemon keeps running after the CLI exits");

    run_cli_with(&bin(), &p, &["stop"]).expect("stop");
    let deadline = Instant::now() + Duration::from_secs(10);
    while running(&p) {
        assert!(Instant::now() < deadline, "daemon did not stop");
        std::thread::sleep(Duration::from_millis(100));
    }
}
