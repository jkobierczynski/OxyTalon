//! Drive the real binary the way a user or agent does: JSON envelopes and exit codes.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Run the CLI with stdout and stderr as pipes, as a script or an agent
/// does, failing if it does not return within a minute. A daemon the CLI
/// starts must not inherit those pipes, or reading them would block until
/// the daemon stops (on Windows std's `Command` passes every inheritable
/// handle; the CLI starts the daemon with an explicit handle list).
fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let (code, json, _) = oxy_timed(project, args, Duration::from_secs(60));
    (code, json)
}

/// [`oxy`] with a time limit; also returns how long it took.
fn oxy_timed(project: &Path, args: &[&str], limit: Duration) -> (i32, serde_json::Value, Duration) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxytalon"));
    cmd.arg("--project")
        .arg(project)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let what = format!("{args:?}");
    let (tx, rx) = mpsc::channel();
    let started = Instant::now();
    std::thread::spawn(move || {
        let _ = tx.send(cmd.output());
    });
    let out = rx
        .recv_timeout(limit)
        .unwrap_or_else(|_| panic!("{what} did not return within {limit:?} (stdout a pipe)"))
        .expect("run oxytalon");
    let took = started.elapsed();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{what}: not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), json, took)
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

    // The module registry: every view and action comes from a module.
    let (code, v) = oxy(&p, &["modules", "list"]);
    assert_eq!(code, 0, "{v}");
    let mods = v["data"].as_array().expect("module list");
    let proxy = mods
        .iter()
        .find(|m| m["id"] == "proxy")
        .expect("proxy module");
    assert_eq!(
        (proxy["kind"].as_str(), proxy["enabled"].as_bool()),
        (Some("core"), Some(true))
    );
    let active = mods
        .iter()
        .find(|m| m["id"] == "scanner.active")
        .expect("active scanner");
    assert!(
        active["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == "active.scan_flows"),
        "{active}"
    );
    let (code, v) = oxy(&p, &["modules", "show", "workflows"]);
    assert_eq!(
        (code, v["data"]["views"][0]["id"].as_str()),
        (0, Some("workflows")),
        "{v}"
    );
    assert_eq!(oxy(&p, &["modules", "show", "nope"]).0, 3);
    // A new project: the active scanner is off until a person enables it.
    assert_eq!(active["enabled"], false, "{active}");
    let (code, v) = oxy(&p, &["modules", "enable", "scanner.active"]);
    assert_eq!(
        (code, v["data"]["enabled"].as_bool()),
        (0, Some(true)),
        "{v}"
    );
    assert_eq!(
        oxy(&p, &["modules", "disable", "proxy"]).0,
        2,
        "core modules stay on"
    );
    let (code, v) = oxy(&p, &["modules", "loadable", "--deny", "scanner.active"]);
    assert_eq!(
        (code, v["data"]["denied"][0].as_str()),
        (0, Some("scanner.active")),
        "{v}"
    );
    let (code, v) = oxy(&p, &["modules", "show", "scanner.active"]);
    assert_eq!(
        (code, v["data"]["enabled"].as_bool()),
        (0, Some(false)),
        "{v}"
    );
    assert_eq!(
        oxy(&p, &["modules", "enable", "scanner.active"]).0,
        1,
        "not loadable"
    );
    let (code, v) = oxy(&p, &["modules", "loadable", "--allow", "scanner.active"]);
    assert_eq!(
        (code, v["data"]["denied"].as_array().map(Vec::len)),
        (0, Some(0)),
        "{v}"
    );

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
    // project.create, modules.set (setup), engine.start, the three module
    // changes above, engagement.new and two working-scope changes.
    assert_eq!(v["data"]["verified"], 9, "{v}");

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

/// `oxytalon network hosts`: set, list, used by scope checks, removed;
/// bad input refused with exit 2.
#[test]
fn network_host_overrides_from_the_cli() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    let (code, v) = oxy(&p, &["network", "show"]);
    assert_eq!(
        (code, v["data"]["hosts"].as_array().map(Vec::len)),
        (0, Some(0)),
        "{v}"
    );
    let (code, v) = oxy(
        &p,
        &[
            "network",
            "hosts",
            "set",
            "App.Lab.test",
            "10.20.0.15",
            "fd00::15",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"][0]["host"], "app.lab.test", "{v}");
    assert_eq!(v["data"][0]["addresses"][1], "fd00::15", "{v}");
    let (_, v) = oxy(&p, &["scope", "check", "http://app.lab.test/"]);
    assert_eq!(v["data"]["overridden"], true, "{v}");
    assert_eq!(v["data"]["addresses"][0]["ip"], "10.20.0.15", "{v}");
    let (code, _) = oxy(&p, &["network", "hosts", "set", "*.lab.test", "10.0.0.1"]);
    assert_eq!(code, 2, "a wildcard is refused");
    let (code, _) = oxy(&p, &["network", "hosts", "set", "b.lab.test", "not-an-ip"]);
    assert_eq!(code, 2, "a bad address is refused");
    let (code, v) = oxy(&p, &["network", "hosts", "rm", "app.lab.test"]);
    assert_eq!(
        (code, v["data"].as_array().map(Vec::len)),
        (0, Some(0)),
        "{v}"
    );
    assert_eq!(oxy(&p, &["network", "hosts", "rm", "app.lab.test"]).0, 3);

    // Upstream proxies: added in order, the password never shown, kept
    // when other rules change, removed by position.
    let (code, v) = oxy(
        &p,
        &[
            "network",
            "upstream",
            "add",
            "http://me:hunter2@proxy.corp:3128",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"][0]["proxy"], "http://me@proxy.corp:3128", "{v}");
    assert_eq!(v["data"][0]["has_password"], true, "{v}");
    let (code, v) = oxy(
        &p,
        &[
            "network",
            "upstream",
            "add",
            "direct",
            "--host",
            "*.lab.test",
            "--at",
            "1",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"][0]["proxy"], serde_json::Value::Null, "{v}");
    assert_eq!(v["data"][1]["has_password"], true, "password kept: {v}");
    let (_, v) = oxy(&p, &["scope", "check", "http://203.0.113.9/"]);
    assert_eq!(v["data"]["upstream"], "http://me@proxy.corp:3128", "{v}");
    let (code, _) = oxy(&p, &["network", "upstream", "add", "ftp://x:1"]);
    assert_eq!(code, 2, "a bad scheme is refused");
    let (code, v) = oxy(
        &p,
        &[
            "network",
            "passthrough",
            "add",
            "*.Pinned.test:443",
            "telemetry.test",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"][0], "*.pinned.test:443", "{v}");
    assert_eq!(oxy(&p, &["network", "passthrough", "add", "x.test:0"]).0, 2);
    let (code, v) = oxy(&p, &["network", "passthrough", "rm", "telemetry.test"]);
    assert_eq!(
        (code, v["data"].as_array().map(Vec::len)),
        (0, Some(1)),
        "{v}"
    );
    // Client certificates from PEM files (a throwaway CA's own pair).
    let ca = tempdir();
    oxytalon_proxy::CertificateAuthority::load_or_create(ca.path()).unwrap();
    let cert = ca.path().join("ca").join("ca.pem");
    let key = ca.path().join("ca").join("ca.key.pem");
    let (code, v) = oxy(
        &p,
        &[
            "network",
            "certs",
            "add",
            "*.mtls.test",
            "--cert",
            cert.to_str().unwrap(),
            "--key",
            key.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"][0]["host"], "*.mtls.test", "{v}");
    assert_eq!(
        v["data"][0]["sha256"].as_str().map(str::len),
        Some(64),
        "{v}"
    );
    let key_text = std::fs::read_to_string(&key).unwrap();
    let (_, v) = oxy(&p, &["network", "show"]);
    assert!(
        !v.to_string().contains(key_text.lines().nth(1).unwrap()),
        "{v}"
    );
    let (code, _) = oxy(
        &p,
        &[
            "network",
            "certs",
            "add",
            "a.test",
            "--cert",
            key.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 2, "a key alone is not a certificate");
    let (code, v) = oxy(&p, &["network", "certs", "rm", "*.mtls.test"]);
    assert_eq!(
        (code, v["data"].as_array().map(Vec::len)),
        (0, Some(0)),
        "{v}"
    );
    let (code, v) = oxy(&p, &["network", "upstream", "rm", "2"]);
    assert_eq!(
        (code, v["data"].as_array().map(Vec::len)),
        (0, Some(1)),
        "{v}"
    );
    let (code, v) = oxy(&p, &["audit", "--limit", "20"]);
    assert_eq!(code, 0, "{v}");
    let audit = v.to_string();
    assert!(audit.contains("network.hosts.set"), "{v}");
    assert!(
        audit.contains("network.upstream.set") && !audit.contains("hunter2"),
        "{v}"
    );
}

fn oxytalon_not_running(p: &Path) -> bool {
    oxy(p, &["stop"]).1["data"]["stopped"] == false
}

/// Regression test (Windows hung here before): `oxytalon status` with
/// stdout a pipe starts the daemon and returns promptly; the daemon does not
/// keep the pipe open. A daemon start takes at most about 5 s.
#[test]
fn piped_status_returns_when_it_starts_the_daemon() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    let (code, v, took) = oxy_timed(&p, &["status"], Duration::from_secs(30));
    assert_eq!(code, 0, "{v}");
    eprintln!("status (starting the daemon) returned after {took:?}");
    assert!(took < Duration::from_secs(15), "took {took:?}");
    // The daemon really runs (a second call only connects).
    let (code, v2) = oxy(&p, &["status", "--no-start"]);
    assert_eq!(code, 0, "{v2}");
    assert_eq!(v["data"]["pid"], v2["data"]["pid"]);
}

/// Windows: the project directory, `run/`, `ca/` and the keys are
/// owner-only (this user and SYSTEM, protected DACL), read back from disk.
#[cfg(windows)]
#[test]
fn project_files_are_owner_only() {
    use oxytalon_winsec::{grants_only_me, path_dacl};
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    assert_eq!(oxy(&p, &["status"]).0, 0);
    let out = dir.path().join("ca.pem");
    let (code, v) = oxy(&p, &["ca", "export", "--out", out.to_str().unwrap()]);
    assert_eq!(code, 0, "{v}");
    for (path, protected) in [
        (p.clone(), true),
        (p.join("run"), true),
        (p.join("ca"), true),
        (p.join("ca").join("ca.key.pem"), false),
        (p.join("ca").join("leaf.key.pem"), false),
        (p.join("run").join("daemon.log"), false),
        (p.join(oxytalon_core::PROJECT_MARKER), false),
    ] {
        let dacl = path_dacl(&path).unwrap();
        eprintln!("{}: {dacl}", path.display());
        assert!(
            grants_only_me(&dacl, protected).unwrap(),
            "{}: {dacl}",
            path.display()
        );
    }
}

/// Windows: a project whose ACLs are wider (created before this release, or
/// changed by hand) is made owner-only when the daemon starts, and the
/// change is logged.
#[cfg(windows)]
#[test]
fn existing_project_is_tightened_on_daemon_start() {
    use oxytalon_winsec::{grants_only_me, path_dacl};
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let out = dir.path().join("ca.pem");
    let (code, v) = oxy(
        &p,
        &["--oneshot", "ca", "export", "--out", out.to_str().unwrap()],
    );
    assert_eq!(code, 0, "{v}");
    // Let local users (BUILTIN\Users) read the project and the CA key.
    for (path, grant) in [
        (p.clone(), "*S-1-5-32-545:(OI)(CI)R"),
        (p.join("ca"), "*S-1-5-32-545:(OI)(CI)R"),
        (p.join("ca").join("ca.key.pem"), "*S-1-5-32-545:R"),
    ] {
        let st = Command::new("icacls")
            .arg(&path)
            .args(["/grant", grant])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
        let dacl = path_dacl(&path).unwrap();
        assert!(!grants_only_me(&dacl, false).unwrap(), "{dacl}");
    }
    let _stop = StopOnDrop(&p);
    assert_eq!(oxy(&p, &["status"]).0, 0);
    for (path, protected) in [
        (p.clone(), true),
        (p.join("ca"), true),
        (p.join("ca").join("ca.key.pem"), false),
        (p.join(oxytalon_core::PROJECT_MARKER), false),
    ] {
        let dacl = path_dacl(&path).unwrap();
        assert!(
            grants_only_me(&dacl, protected).unwrap(),
            "{}: {dacl}",
            path.display()
        );
    }
    let log = std::fs::read_to_string(p.join("run").join("daemon.log")).unwrap();
    assert!(log.contains("made owner-only"), "{log}");
    // BUILTIN\Users is `BU` in SDDL.
    assert!(log.contains(";BU)"), "the old ACL is logged: {log}");
}

/// Windows: if another process holds the project's pipe name with a pipe
/// that is not ours (here: owned by Administrators; the CI runner is one),
/// the CLI refuses it with `permission_denied` and does not start a daemon.
#[cfg(windows)]
#[test]
fn cli_refuses_a_squatted_pipe() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let name = oxytalon_api::pipe_name(&std::fs::canonicalize(&p).unwrap());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _guard = rt.enter();
    let squatter = oxytalon_winsec::create_pipe_with_sddl(
        tokio::net::windows::named_pipe::ServerOptions::new().first_pipe_instance(true),
        &name,
        "O:BAD:(A;;FA;;;WD)",
    );
    let Ok(_squatter) = squatter else {
        eprintln!("SKIPPED: cannot create a pipe owned by Administrators: {squatter:?}");
        return;
    };
    // One more waiting instance: each refused client uses one up (the
    // squatter never disconnects it).
    let _second = oxytalon_winsec::create_pipe_with_sddl(
        &tokio::net::windows::named_pipe::ServerOptions::new(),
        &name,
        "O:BAD:(A;;FA;;;WD)",
    )
    .unwrap();
    let (code, v) = oxy(&p, &["status"]);
    assert_eq!(code, 1, "{v}");
    assert_eq!(v["error"]["code"], "permission_denied", "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("squatting"),
        "{v}"
    );
    assert!(
        !p.join("run").join("daemon.log").exists(),
        "no daemon was started"
    );
    let (code, v) = oxy(&p, &["stop"]);
    assert_eq!(
        (code, &v["error"]["code"]),
        (1, &serde_json::json!("permission_denied")),
        "{v}"
    );
}

/// Run the CLI in `cwd` without `--project`, with `env` set: returns the exit
/// code, the envelope and stderr.
fn oxy_in(cwd: &Path, env: &[(&str, &Path)], args: &[&str]) -> (i32, serde_json::Value, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxytalon"));
    cmd.current_dir(cwd)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .env_remove("OXYTALON_PROJECT")
        .env_remove("OXYTALON_REMOTE")
        .env_remove("OXYTALON_ENGAGEMENT")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run oxytalon");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {stdout}"));
    (
        out.status.code().unwrap_or(-1),
        json,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A command that finds its project in the current directory or the
/// environment says which one, and `--expect-engagement` refuses to act on
/// a project whose daemon has another engagement open (the U-1 mix-up: a
/// policy change landing on another project than the one under test).
#[test]
fn the_project_a_command_reaches_is_never_silent() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);
    let _stop = StopOnDrop(&p);
    let (code, v) = oxy(
        &p,
        &[
            "engagement",
            "new",
            "--name",
            "lab2",
            "--allow",
            "x.example",
        ],
    );
    assert_eq!(code, 0, "{v}");
    let id = v["data"]["id"].as_i64().unwrap();
    let label = std::path::absolute(&p).unwrap().display().to_string();

    // Named on the command line: the envelope says which, nothing on stderr.
    let (code, v) = oxy(&p, &["scope", "show"]);
    assert_eq!((code, v["project"].as_str()), (0, Some(label.as_str())));

    // From the current directory: the envelope and a notice on stderr. The
    // directory is named as the system reports it (macOS: /tmp is
    // /private/tmp), so compare the paths it resolves to.
    let (code, v, err) = oxy_in(&p, &[], &["scope", "show"]);
    assert_eq!(code, 0, "{v}");
    let named = v["project"].as_str().unwrap();
    assert_eq!(
        std::fs::canonicalize(named).unwrap(),
        std::fs::canonicalize(&p).unwrap(),
        "{v}"
    );
    assert!(
        err.contains(named) && err.contains("current directory"),
        "{err}"
    );

    // From OXYTALON_PROJECT, run elsewhere.
    let (code, v, err) = oxy_in(dir.path(), &[("OXYTALON_PROJECT", &p)], &["scope", "show"]);
    assert_eq!(
        (code, v["project"].as_str()),
        (0, Some(label.as_str())),
        "{v}"
    );
    assert!(err.contains("OXYTALON_PROJECT"), "{err}");

    // The engagement guard: by name or id it passes, otherwise it refuses
    // before the command runs, naming the project and what it has open.
    for want in ["lab2", &id.to_string()] {
        let (code, v) = oxy(&p, &["--expect-engagement", want, "scope", "show"]);
        assert_eq!(code, 0, "{want}: {v}");
    }
    let (code, v) = oxy(
        &p,
        &["--expect-engagement", "metasploitable2", "agent", "stop"],
    );
    assert_eq!(
        (code, v["error"]["code"].as_str()),
        (1, Some("conflict")),
        "{v}"
    );
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(msg.contains(&label) && msg.contains("lab2"), "{msg}");
    let (_, v) = oxy(&p, &["agent", "policy", "show"]);
    assert_eq!(
        v["data"]["stopped"], false,
        "the refused command did not run: {v}"
    );
}
