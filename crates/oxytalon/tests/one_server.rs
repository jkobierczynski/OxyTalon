//! One server runs on a computer at a time, whoever starts it: a person, an
//! agent through MCP or an agent with a shell. The other tests switch this off
//! (`.cargo/config.toml`), so each here has a lock and a home of its own.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// A computer of its own, as far as the lock is concerned.
struct Computer {
    dir: tempfile::TempDir,
    lock: String,
}

impl Computer {
    fn new() -> Computer {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = if cfg!(unix) {
            tempfile::tempdir_in("/tmp")
        } else {
            tempfile::tempdir()
        }
        .unwrap();
        let n = N.fetch_add(1, Ordering::Relaxed);
        let c = Computer {
            dir,
            lock: format!("oxytalon-test-server-{}-{n}", std::process::id()),
        };
        for p in ["a", "b"] {
            let (code, v, _) = c.run(c.dir.path(), &["--project", p, "init"]);
            assert_eq!(code, 0, "{v}");
        }
        std::fs::create_dir(c.path("elsewhere")).unwrap();
        c
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> Command {
        let home = self.dir.path();
        let mut c = Command::new(env!("CARGO_BIN_EXE_oxytalon"));
        c.current_dir(cwd)
            .args(args)
            .env("OXYTALON_LOG", "warn")
            .env("OXYTALON_SEVERAL_SERVERS", "0")
            .env("OXYTALON_SERVER_LOCK", &self.lock)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join("conf"))
            .env("APPDATA", home.join("conf"))
            .env_remove("OXYTALON_PROJECT")
            .env_remove("OXYTALON_REMOTE")
            .env_remove("OXYTALON_ENGAGEMENT")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    fn run(&self, cwd: &Path, args: &[&str]) -> (i32, Value, String) {
        let out = self.command(cwd, args).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        (
            out.status.code().unwrap_or(-1),
            serde_json::from_str(text.lines().last().unwrap_or("null")).unwrap_or(Value::Null),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// A command for a project that is named.
    fn on(&self, project: &str, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["--project", project];
        all.extend_from_slice(args);
        let (code, v, _) = self.run(self.dir.path(), &all);
        (code, v)
    }

    fn start(&self, project: &str) -> Value {
        let (code, v) = self.on(project, &["status"]);
        assert_eq!(code, 0, "{v}");
        v["data"].clone()
    }

    fn runs(&self, project: &str) -> bool {
        self.on(project, &["status", "--no-start"]).0 == 0
    }
}

impl Drop for Computer {
    fn drop(&mut self) {
        for p in ["a", "b"] {
            self.on(p, &["stop"]);
        }
    }
}

/// Whether `v` refuses because the server of `project` runs.
fn names(v: &Value, project: &str) -> bool {
    let m = v["error"]["message"].as_str().unwrap_or_default();
    v["error"]["code"] == "conflict"
        && m.contains("already runs on this computer")
        && (m.contains(&format!("/{project},")) || m.contains(&format!("\\{project},")))
        && !m.contains(r"\\?\")
}

#[test]
fn a_second_project_gets_no_server_while_one_runs() {
    let c = Computer::new();
    c.start("a");
    let (code, v) = c.on("b", &["status"]);
    assert_ne!(code, 0);
    assert!(names(&v, "a"), "{v}");
    // Not by starting the server by hand either.
    let (code, v) = c.on("b", &["daemon"]);
    assert_ne!(code, 0);
    assert!(names(&v, "a"), "{v}");
    assert!(!c.runs("b"));
    assert!(c.runs("a"));

    assert_eq!(c.on("a", &["stop"]).0, 0);
    c.start("b");
    let (_, v) = c.on("a", &["status"]);
    assert!(names(&v, "b"), "{v}");
}

#[test]
fn a_server_that_was_killed_does_not_keep_the_next_from_starting() {
    let c = Computer::new();
    let pid = c.start("a")["pid"].as_u64().unwrap().to_string();
    let killed = if cfg!(windows) {
        Command::new("taskkill").args(["/F", "/PID", &pid]).output()
    } else {
        Command::new("kill").args(["-9", &pid]).output()
    };
    assert!(killed.unwrap().status.success());
    let until = Instant::now() + Duration::from_secs(10);
    while c.runs("a") {
        assert!(Instant::now() < until, "still answers");
        std::thread::sleep(Duration::from_millis(50));
    }
    // The file still names `a`, whose server is gone.
    c.start("b");
}

#[test]
fn a_command_outside_a_project_reaches_the_server_that_runs() {
    let c = Computer::new();
    let elsewhere = c.path("elsewhere");
    let (code, v, _) = c.run(&elsewhere, &["status"]);
    assert_ne!(code, 0);
    assert_eq!(v["error"]["code"], "not_found", "{v}");

    let pid = c.start("a")["pid"].clone();
    let (code, v, _) = c.run(&elsewhere, &["status"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["pid"], pid);
    let (code, v, err) = c.run(&elsewhere, &["flows", "query"]);
    assert_eq!(code, 0, "{v}");
    assert!(
        err.contains("the server that runs on this computer"),
        "{err}"
    );
    // In a project's directory, that project is meant.
    let (_, v, _) = c.run(&c.path("b"), &["status"]);
    assert!(names(&v, "a"), "{v}");
    // Stopping needs the project's name.
    let (_, v, _) = c.run(&elsewhere, &["stop"]);
    assert_eq!(v["data"]["stopped"], false, "{v}");
    assert!(c.runs("a"));
}

/// What the MCP tool `status` answers to an agent whose server is started
/// with `args`.
fn mcp_status(c: &Computer, args: &[&str]) -> Value {
    let mut child = c
        .command(&c.path("elsewhere"), args)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for m in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "bot", "version": "1"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "status", "arguments": {}}}),
    ] {
        writeln!(input, "{m}").unwrap();
    }
    // It ends with its input, so that stays open until it has answered.
    let answer = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .filter_map(|l| serde_json::from_str::<Value>(&l).ok())
        .find(|v| v["id"] == 2);
    drop(input);
    let out = child.wait_with_output().unwrap();
    answer.unwrap_or_else(|| json!({ "stderr": String::from_utf8_lossy(&out.stderr) }))
}

#[test]
fn an_agent_joins_the_server_that_runs_and_starts_none_beside_it() {
    let c = Computer::new();
    c.start("a");
    let v = mcp_status(&c, &["mcp"]);
    let text = v["result"]["content"][0]["text"].as_str().unwrap_or("null");
    let status: Value = serde_json::from_str(text).unwrap();
    let project = status["project"].as_str().unwrap_or_else(|| panic!("{v}"));
    assert_eq!(Path::new(project).file_name().unwrap(), "a", "{v}");

    let b = c.path("b");
    let v = mcp_status(&c, &["--project", b.to_str().unwrap(), "mcp"]);
    assert!(
        v.to_string().contains("already runs on this computer"),
        "{v}"
    );
    assert!(!c.runs("b"));
}

#[test]
fn a_machine_for_several_projects_can_switch_the_limit_off() {
    let c = Computer::new();
    c.start("a");
    let out = c
        .command(c.dir.path(), &["--project", "b", "status"])
        .env("OXYTALON_SEVERAL_SERVERS", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(c.runs("a") && c.runs("b"));
}

/// What the server does is in its Logger, not only in a file beside it.
#[test]
fn the_server_tells_what_it_does() {
    let c = Computer::new();
    let out = c
        .command(c.dir.path(), &["--project", "a", "status"])
        .env("OXYTALON_LOG", "info")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let lines = || {
        let (code, v) = c.on("a", &["logger", "timeline", "--kind", "server"]);
        assert_eq!(code, 0, "{v}");
        v["data"].to_string()
    };
    let until = Instant::now() + Duration::from_secs(20);
    while !lines().contains("daemon listening") {
        assert!(Instant::now() < until, "{}", lines());
        std::thread::sleep(Duration::from_millis(100));
    }
    // The last thing it says is there when it is started again.
    assert_eq!(c.on("a", &["stop"]).0, 0);
    let until = Instant::now() + Duration::from_secs(20);
    while c.runs("a") {
        assert!(Instant::now() < until, "the server still runs");
        std::thread::sleep(Duration::from_millis(100));
    }
    c.start("a");
    assert!(lines().contains("daemon stopped"), "{}", lines());
}
