//! `oxytalon oast` through the real binary and daemon: off by default, the
//! interactsh note, a self-hosted listener that a callback reaches while
//! `oast test` polls, and no token in any output.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

fn cmd(project: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxytalon"));
    cmd.arg("--project")
        .arg(project)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .env_remove("OXYTALON_OAST_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn parse(what: &str, stdout: &[u8], stderr: &[u8]) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(stdout);
    serde_json::from_str(stdout.lines().last().unwrap_or("null")).unwrap_or_else(|e| {
        panic!(
            "{what}: not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(stderr)
        )
    })
}

/// Run the CLI with pipes (JSON envelope), failing after a minute.
fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value, String) {
    let mut c = cmd(project, args);
    let what = format!("{args:?}");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(c.output());
    });
    let out = rx
        .recv_timeout(Duration::from_secs(60))
        .unwrap_or_else(|_| panic!("{what} did not return within a minute"))
        .expect("run oxytalon");
    let json = parse(&what, &out.stdout, &out.stderr);
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), json, all)
}

/// A short temporary directory (Unix socket paths are short).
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
fn oast_cli_end_to_end() {
    let dir = tempdir();
    let p = dir.path().join("p");
    assert_eq!(oxy(&p, &["init"]).0, 0);

    // Off by default; nothing starts.
    let (code, v, _) = oxy(&p, &["--oneshot", "oast", "status"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["settings"]["provider"], "off");
    assert_eq!(v["data"]["running"], false);

    // Interactsh is an explicit, ungated choice; the note says what it means.
    let (code, v, all) = oxy(
        &p,
        &[
            "--oneshot",
            "oast",
            "configure",
            "--provider",
            "interactsh",
            "--token",
            "tok-s3cret",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["token_set"], true);
    assert!(v["data"]["note"].as_str().unwrap().contains("third-party"));
    assert!(!all.contains("s3cret"));
    let (code, v, all) = oxy(&p, &["--oneshot", "oast", "status", "--no-sample"]);
    assert_eq!(code, 0, "{v}");
    assert!(
        v["data"]["settings"]["note"]
            .as_str()
            .unwrap()
            .contains("self-hosted")
    );
    assert!(!all.contains("s3cret"));
    let (_, v, _) = oxy(&p, &["--oneshot", "audit", "--limit", "20"]);
    assert!(v.to_string().contains("oast.configure"));
    assert!(!v.to_string().contains("s3cret"));

    // A public listener needs --allow-remote.
    let (code, v, _) = oxy(
        &p,
        &[
            "--oneshot",
            "oast",
            "configure",
            "--provider",
            "self-hosted",
            "--public-url",
            "http://oast.example.test",
            "--listen",
            "0.0.0.0:0",
        ],
    );
    assert_ne!(code, 0, "{v}");
    assert_eq!(v["error"]["code"], "permission_denied");

    // Self-hosted, in the daemon.
    let _stop = StopOnDrop(&p);
    let (code, v, _) = oxy(
        &p,
        &[
            "oast",
            "configure",
            "--provider",
            "self-hosted",
            "--public-url",
            "http://oast.example.test",
            "--listen",
            "127.0.0.1:0",
        ],
    );
    assert_eq!(code, 0, "{v}");
    assert!(v["data"].get("note").is_none() || v["data"]["note"].is_null());
    let (code, v, _) = oxy(&p, &["oast", "status"]);
    assert_eq!(code, 0, "{v}");
    assert_eq!(v["data"]["running"], true, "{v}");
    let bound = v["data"]["listening"].as_str().unwrap().to_string();
    assert!(
        v["data"]["sample"]["url"]
            .as_str()
            .unwrap()
            .starts_with("http://oast.example.test/")
    );

    // `oast test` prints the URL at once, then polls; a request lands.
    let mut child = cmd(&p, &["oast", "test", "--polls", "30", "--interval", "1"])
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    stderr.read_line(&mut line).unwrap();
    let url = line
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap_or_else(|| panic!("no URL in {line:?}"))
        .to_string();
    let path = url.trim_start_matches("http://oast.example.test");
    let mut s = std::net::TcpStream::connect(&bound).unwrap();
    write!(
        s,
        "GET {path}?q=1 HTTP/1.1\r\nHost: oast.example.test\r\n\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(child.wait().unwrap().success(), "{stdout}");
    let v: serde_json::Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(v["data"]["probe"]["url"], url.as_str());
    let got = v["data"]["interactions"].as_array().unwrap();
    assert_eq!(got.len(), 1, "{v}");
    assert_eq!(got[0]["kind"], "http");
    assert!(got[0]["raw"].as_str().unwrap().starts_with("GET /"));

    // Off again: the listener stops.
    let (code, v, _) = oxy(&p, &["oast", "configure", "--provider", "off"]);
    assert_eq!(code, 0, "{v}");
    let (_, v, _) = oxy(&p, &["oast", "status"]);
    assert_eq!(v["data"]["running"], false);
}
