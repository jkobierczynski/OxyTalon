//! Drive the real binary the way a user or agent does: JSON envelopes and exit codes.

use std::io::{Read, Seek};
use std::path::Path;
use std::process::Command;

/// Run the CLI with stdout and stderr in files, not pipes: on Windows the
/// daemon it starts inherits its handles, and a pipe would stay open (and
/// the read block) until the daemon stops.
fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let mut stdout = tempfile::tempfile().unwrap();
    let mut stderr = tempfile::tempfile().unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdout(stdout.try_clone().unwrap())
        .stderr(stderr.try_clone().unwrap())
        .status()
        .expect("run oxytalon");
    let read = |f: &mut std::fs::File| {
        let mut s = String::new();
        f.rewind().unwrap();
        f.read_to_string(&mut s).unwrap();
        s
    };
    let stdout = read(&mut stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{args:?}: not JSON ({e}): {stdout}\nstderr: {}",
            read(&mut stderr)
        )
    });
    (status.code().unwrap_or(-1), json)
}

/// A short temporary directory: Unix socket paths are limited to about 100
/// bytes, and macOS's `$TMPDIR` is long.
fn tempdir() -> tempfile::TempDir {
    if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap()
}

struct StopOnDrop<'a>(&'a Path);
impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        let _ = oxy(self.0, &["stop"]);
    }
}

#[test]
fn spine_end_to_end() {
    let dir = tempdir();
    let p = dir.path().join("p");

    let (code, v) = oxy(&p, &["status", "--no-start"]);
    assert_eq!((code, v["error"]["code"].as_str()), (3, Some("not_found")));
    assert_eq!(oxy(&p, &["init"]).0, 0);
    assert_eq!(oxy(&p, &["init"]).0, 1, "init twice is refused");

    // The first client command starts the daemon.
    let _stop = StopOnDrop(&p);
    let (code, v) = oxy(&p, &["status"]);
    assert_eq!(code, 0, "{v}");
    assert!(v["data"]["engagement"].is_null());

    // Nothing is reachable before an engagement.
    assert_eq!(oxy(&p, &["scope", "check", "93.184.216.34"]).0, 4);

    let scope = dir.path().join("scope.json");
    std::fs::write(
        &scope,
        r#"{"allow":[{"cidr":"93.184.216.0/24","ports":["443"]},{"host":"*.example.com"}]}"#,
    )
    .unwrap();
    let (code, v) = oxy(
        &p,
        &[
            "engagement",
            "new",
            "--name",
            "acme",
            "--scope-file",
            scope.to_str().unwrap(),
        ],
    );
    assert_eq!((code, v["data"]["id"].as_i64()), (0, Some(1)), "{v}");

    assert_eq!(
        oxy(&p, &["scope", "check", "https://93.184.216.34/login"]).0,
        0
    );
    assert_eq!(oxy(&p, &["scope", "check", "93.184.216.34:22"]).0, 4);
    let (code, v) = oxy(&p, &["scope", "check", "http://127.0.0.1:8080"]);
    assert_eq!(code, 4);
    assert_eq!(v["data"]["addresses"][0]["layer"], "engagement");

    // The working scope narrows; it cannot widen.
    assert_eq!(
        oxy(&p, &["scope", "set-working", "--allow", "other.org"]).0,
        0
    );
    assert_eq!(oxy(&p, &["scope", "check", "93.184.216.34"]).0, 4);
    assert_eq!(oxy(&p, &["scope", "check", "1.1.1.1"]).0, 4);
    assert_eq!(oxy(&p, &["scope", "clear-working"]).0, 0);
    assert_eq!(oxy(&p, &["scope", "check", "93.184.216.34"]).0, 0);

    // Bad input is an invalid-argument error, not a crash.
    let (code, v) = oxy(
        &p,
        &["engagement", "new", "--name", "x", "--allow", "http://x/"],
    );
    assert_eq!(
        (code, v["error"]["code"].as_str()),
        (2, Some("invalid_argument")),
        "{v}"
    );

    let (code, v) = oxy(&p, &["audit", "--verify"]);
    assert_eq!(code, 0);
    assert_eq!(v["data"]["verified"], 5, "{v}");

    // The proxy: loopback only unless explicitly allowed, one at a time, audited.
    let (code, v) = oxy(&p, &["proxy", "start", "--listen", "0.0.0.0:0"]);
    assert_eq!(
        (code, v["error"]["code"].as_str()),
        (1, Some("permission_denied")),
        "{v}"
    );
    let (code, v) = oxy(&p, &["proxy", "start", "--listen", "127.0.0.1:0"]);
    assert_eq!(code, 0, "{v}");
    let listen = v["data"]["listen"].as_str().unwrap().to_string();
    assert_eq!(
        oxy(&p, &["proxy", "status"]).1["data"]["listen"],
        listen.as_str()
    );
    assert_eq!(
        oxy(&p, &["proxy", "start", "--listen", "127.0.0.1:0"]).1["error"]["code"],
        "conflict"
    );
    let ca = dir.path().join("ca.pem");
    assert_eq!(
        oxy(&p, &["ca", "export", "--out", ca.to_str().unwrap()]).0,
        0
    );
    assert!(
        std::fs::read_to_string(&ca)
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----")
    );
    assert_eq!(oxy(&p, &["proxy", "stop"]).0, 0);
    assert_eq!(oxy(&p, &["proxy", "status"]).1["data"]["running"], false);

    // While the daemon owns the project, a one-shot engine is refused.
    let (code, v) = oxy(&p, &["--oneshot", "status"]);
    assert_eq!(
        (code, v["error"]["code"].as_str()),
        (1, Some("conflict")),
        "{v}"
    );

    assert_eq!(oxy(&p, &["stop"]).1["data"]["stopped"], true);

    // One-shot runs the same API in-process, with no daemon left behind.
    let (code, v) = oxy(&p, &["--oneshot", "scope", "check", "93.184.216.34"]);
    assert_eq!(code, 0, "{v}");
    let (code, v) = oxy(&p, &["--oneshot", "audit", "--verify"]);
    assert_eq!(code, 0, "{v}");
    let actions: Vec<&str> = v["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    // Daemon stop, first one-shot start and stop, this one-shot start.
    assert_eq!(
        &actions[actions.len() - 4..],
        ["engine.stop", "engine.start", "engine.stop", "engine.start"]
    );
    assert!(
        oxytalon_not_running(&p),
        "no daemon after one-shot commands"
    );
    let (code, _) = oxy(&p, &["--oneshot", "events", "tail"]);
    assert_eq!(code, 2);
}

fn oxytalon_not_running(p: &Path) -> bool {
    oxy(p, &["stop"]).1["data"]["stopped"] == false
}
