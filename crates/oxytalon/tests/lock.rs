//! `oxytalon lock`: with the passphrase lock on, a program of the owner's own
//! account tries to act as the owner through the CLI and the API, without
//! the passphrase. Every process here gets a home directory of its own, so
//! the lock of whoever runs the tests is neither used nor touched.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const PASS: &str = "correct horse battery";
const NEXT: &str = "another long passphrase";

struct Lab {
    _dir: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
}

impl Lab {
    fn new() -> Lab {
        // Short: Unix socket paths are limited to about 100 bytes.
        let dir = if cfg!(unix) {
            tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
        } else {
            tempfile::Builder::new().prefix("oxy").tempdir()
        }
        .unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let lab = Lab {
            home,
            project: dir.path().join("p"),
            _dir: dir,
        };
        lab.ok(&["init"]);
        lab
    }

    /// Run the CLI with `input` on its standard input.
    fn oxy(&self, args: &[&str], input: &str) -> (i32, Value, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
            .arg("--project")
            .arg(&self.project)
            .args(args)
            .env("OXYTALON_LOG", "warn")
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("conf"))
            .env("APPDATA", self.home.join("conf"))
            .env_remove("OXYTALON_DEFAULTS")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run oxytalon");
        // A command that needs no input may be gone already.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let json = serde_json::from_str(text.lines().last().unwrap_or("null"))
            .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"));
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.code().unwrap_or(-1), json, err)
    }

    fn ok(&self, args: &[&str]) -> Value {
        let (code, out, err) = self.oxy(args, "");
        assert_eq!(code, 0, "{args:?}: {out} {err}");
        out["data"].clone()
    }

    /// As the owner: with a passphrase on standard input.
    fn with(&self, passphrase: &str, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["--passphrase-stdin"];
        all.extend(args);
        let (code, out, _) = self.oxy(&all, &format!("{passphrase}\n"));
        (code, out)
    }

    fn owner(&self, args: &[&str]) -> Value {
        let (code, out) = self.with(PASS, args);
        assert_eq!(code, 0, "{args:?}: {out}");
        out["data"].clone()
    }

    /// The error code of a command run without the passphrase.
    fn refused(&self, args: &[&str]) -> String {
        let (code, out, _) = self.oxy(args, "");
        assert_ne!(code, 0, "{args:?} went through: {out}");
        out["error"]["code"].as_str().unwrap().to_string()
    }

    fn lock_file(&self) -> PathBuf {
        PathBuf::from(self.ok(&["lock", "status"])["file"].as_str().unwrap())
    }

    fn audit(&self) -> Vec<(String, String, String)> {
        let entries = self.ok(&["audit", "--limit", "500"]);
        let list = entries["entries"].as_array().unwrap().clone();
        let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
        list.iter()
            .map(|e| (s(&e["actor"]), s(&e["action"]), s(&e["result"])))
            .collect()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for p in [PASS, NEXT, ""] {
            if self.with(p, &["--no-start", "stop"]).0 == 0 {
                return;
            }
        }
        // The lock was broken on purpose and cannot be opened: without its
        // file the next start has none, but this daemon keeps it.
        eprintln!("a test daemon is still running for {:?}", self.project);
    }
}

/// An origin that counts what reaches it.
fn origin() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let _ = s.read(&mut [0; 4096]);
            seen.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    (port, hits)
}

#[test]
fn without_the_passphrase_a_shell_is_only_an_agent() {
    let lab = Lab::new();
    let (port, hits) = origin();
    let raw = lab.home.join("raw.txt");
    std::fs::write(
        &raw,
        format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    )
    .unwrap();
    let write = |name: &str, scope: Value| {
        let f = lab.home.join(name);
        std::fs::write(&f, scope.to_string()).unwrap();
        f.to_str().unwrap().to_string()
    };
    let scope = write(
        "scope.json",
        json!({ "allow": [{ "cidr": "127.0.0.1/32", "ports": [port.to_string()] }] }),
    );
    let wide = write("wide.json", json!({ "allow": [{ "cidr": "0.0.0.0/0" }] }));
    let target = format!("http://127.0.0.1:{port}");

    // Off, nothing changes.
    assert_eq!(lab.ok(&["lock", "status"])["on"], false);
    lab.ok(&["engagement", "new", "--name", "lab", "--scope-file", &scope]);
    lab.ok(&[
        "replay",
        "new",
        "--target",
        &target,
        "--raw",
        raw.to_str().unwrap(),
        "--name",
        "one",
    ]);
    lab.ok(&["replay", "send", "one"]);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Too short is refused, and nothing is set.
    let (code, out) = lab.with("short", &["lock", "set"]);
    assert_eq!(
        (code, &out["error"]["code"]),
        (2, &"invalid_argument".into())
    );
    assert_eq!(lab.ok(&["lock", "status"])["on"], false);
    let set = lab.owner(&["lock", "set"]);
    assert_eq!((&set["on"], &set["unlocked"]), (&true.into(), &true.into()));
    // A second lock over it needs the first passphrase.
    let (code, out) = lab.with(NEXT, &["lock", "set"]);
    assert_eq!((code, &out["error"]["code"]), (1, &"conflict".into()));

    // Reading goes on; sending waits for the owner.
    lab.ok(&["flows", "query"]);
    let s = lab.ok(&["status"]);
    assert_eq!(s["lock"]["on"], true);
    assert_eq!(s["lock"]["unlocked"], false);
    assert_eq!(lab.refused(&["replay", "send", "one"]), "pending_approval");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "nothing was sent");

    // It cannot approve that, nor widen what it may do.
    for args in [
        &["approvals", "approve", "1"][..],
        &["agent", "policy", "set", "--mode", "auto"],
        &["agent", "resume"],
        &["engagement", "new", "--name", "mine", "--scope-file", &wide],
        &["scope", "set-working", "--scope-file", &wide],
        &["workflow", "shell", "on"],
        &["console", "allow", "on"],
        &["stop"],
        &["--oneshot", "agent", "policy", "set", "--mode", "auto"],
    ] {
        let code = lab.refused(args);
        // Another daemon holds the project: no way round it either.
        let want = if args[0] == "--oneshot" {
            "conflict"
        } else {
            "locked"
        };
        assert_eq!(code, want, "{args:?}");
    }
    // Nor take the lock off, change it or guess it.
    assert_eq!(
        lab.with("a wrong passphrase", &["lock", "remove"]).1["error"]["code"],
        "permission_denied"
    );
    assert_eq!(
        lab.oxy(
            &["--passphrase-stdin", "lock", "change"],
            &format!("a wrong passphrase\n{NEXT}\n")
        )
        .1["error"]["code"],
        "permission_denied"
    );
    let (_, out) = lab.with("a wrong passphrase", &["approvals", "approve", "1"]);
    assert_eq!(out["error"]["code"], "permission_denied", "{out}");
    // By now even the right one has to wait, but not for long.
    let (_, out) = lab.with(PASS, &["approvals", "approve", "1"]);
    assert_eq!(out["error"]["code"], "conflict", "{out}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // What only takes rights away needs no passphrase.
    lab.ok(&["approvals", "reject", "1"]);
    lab.ok(&["agent", "stop"]);
    assert_eq!(lab.refused(&["agent", "resume"]), "locked");
    assert_eq!(lab.refused(&["replay", "send", "one"]), "permission_denied");

    // The owner still can do all of it.
    let until = Instant::now() + Duration::from_secs(20);
    while lab.with(PASS, &["agent", "resume"]).0 != 0 {
        assert!(Instant::now() < until, "the owner is not let in again");
        std::thread::sleep(Duration::from_millis(500));
    }
    lab.owner(&["replay", "send", "one"]);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // The audit log tells the two apart, and has no passphrase in it.
    let audit = lab.audit();
    let has = |actor: &str, action: &str, result: &str| {
        audit
            .iter()
            .any(|(a, b, r)| a.starts_with(actor) && b == action && r == result)
    };
    assert!(
        has("agent:no-passphrase", "approval.request", "pending"),
        "{audit:?}"
    );
    assert!(
        has("agent:no-passphrase", "approval.reject", "ok"),
        "{audit:?}"
    );
    assert!(
        has("user:", "lock.unlock", "permission_denied"),
        "{audit:?}"
    );
    assert!(has("user:", "lock.unlock", "ok"), "{audit:?}");
    let all = lab.ok(&["audit", "--limit", "500"]).to_string();
    assert!(!all.contains(PASS) && !all.contains("a wrong passphrase"));

    // The key of the stored secrets under a passphrase of its own: the lock's
    // comes first.
    let project = "a passphrase for this project";
    let under = ["--passphrase-stdin", "secrets", "key", "passphrase"];
    let (code, out, _) = lab.oxy(&under, &format!("{PASS}\n{project}\n"));
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["holder"], "passphrase");
    let (_, out, _) = lab.oxy(&under, &format!("a wrong passphrase\n{project}\n"));
    assert_eq!(out["error"]["code"], "permission_denied");

    // A new passphrase ends the old one.
    let (code, out, _) = lab.oxy(
        &["--passphrase-stdin", "lock", "change"],
        &format!("{PASS}\n{NEXT}\n"),
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        lab.with(PASS, &["agent", "resume"]).1["error"]["code"],
        "permission_denied"
    );
    let (code, out) = lab.with(NEXT, &["lock", "remove"]);
    assert_eq!(code, 0, "{out}");
    lab.ok(&["replay", "send", "one"]);
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[test]
fn a_lock_file_that_goes_away_is_not_forgotten() {
    let lab = Lab::new();
    lab.owner(&["lock", "set"]);
    let file = lab.lock_file();
    assert!(file.starts_with(&lab.home), "{file:?}");
    let mine = std::fs::read(&file).unwrap();
    assert!(!String::from_utf8_lossy(&mine).contains(PASS));

    // Deleted under a running daemon: it keeps the lock it has.
    std::fs::remove_file(&file).unwrap();
    assert_eq!(lab.refused(&["agent", "resume"]), "locked");
    assert_ne!(lab.ok(&["lock", "status"])["problem"], "");
    // Nor can another one be set over it.
    assert_eq!(
        lab.with(NEXT, &["lock", "set"]).1["error"]["code"],
        "conflict"
    );
    // The next start has no lock, says so and does not stop saying it.
    lab.owner(&["stop"]);
    wait_until_stopped(&lab.project);
    let (code, _, err) = lab.oxy(&["flows", "query"], "");
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("WARNING"), "{err}");
    let s = lab.ok(&["lock", "status"]);
    assert_eq!(s["on"], false);
    assert_ne!(s["notice"], "", "{s}");
    assert!(
        lab.audit().iter().any(|(_, a, _)| a == "lock.gone"),
        "{:?}",
        lab.audit()
    );
    lab.ok(&["lock", "dismiss"]);
    assert_eq!(lab.ok(&["lock", "status"])["notice"], "");

    // A file nobody can read lets nobody in.
    std::fs::write(&file, b"{").unwrap();
    assert_eq!(lab.refused(&["agent", "resume"]), "locked");
    assert_eq!(
        lab.with(PASS, &["agent", "resume"]).1["error"]["code"],
        "locked"
    );
    std::fs::write(&file, &mine).unwrap();
    lab.owner(&["agent", "resume"]);
}

fn wait_until_stopped(project: &Path) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let until = Instant::now() + Duration::from_secs(20);
    while rt.block_on(oxytalon_api::connect(project)).is_ok() {
        assert!(Instant::now() < until, "the daemon does not stop");
        std::thread::sleep(Duration::from_millis(50));
    }
}
