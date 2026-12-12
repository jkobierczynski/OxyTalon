//! `oxytalon proxy defaults` and `oxytalon init`: a person saves a
//! project's proxy settings as the defaults for new projects, and `init`
//! copies them into the next project (unless `--no-defaults`). The daemon
//! the CLI starts finds the file through `OXYTALON_DEFAULTS`.

use std::path::Path;
use std::process::{Command, Stdio};

fn oxy(project: &Path, defaults: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .env("OXYTALON_DEFAULTS", defaults)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .expect("run oxytalon");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json = serde_json::from_str(stdout.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {stdout}"));
    (out.status.code().unwrap_or(-1), json)
}

struct Stop<'a>(&'a Path, &'a Path);
impl Drop for Stop<'_> {
    fn drop(&mut self) {
        let _ = oxy(self.0, self.1, &["stop"]);
    }
}

#[test]
fn defaults_saved_from_one_project_are_copied_into_the_next() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let file = dir.path().join("conf").join("defaults.json");
    let a = dir.path().join("a");
    let (code, out) = oxy(&a, &file, &["init"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["defaults"]["found"], false, "{out}");
    let _stop_a = Stop(&a, &file);
    let (code, out) = oxy(
        &a,
        &file,
        &[
            "proxy",
            "listeners",
            "add",
            "main",
            "--listen",
            "127.0.0.1:0",
            "--no-autostart",
            "--no-ca-page",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["listeners"][0]["ca_page"], false, "{out}");
    let (code, out) = oxy(
        &a,
        &file,
        &["proxy", "logging", "set", "--record-refused", "off"],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out) = oxy(&a, &file, &["proxy", "defaults", "show"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["exists"], false, "{out}");
    let (code, out) = oxy(
        &a,
        &file,
        &["proxy", "defaults", "save", "--section", "nope"],
    );
    assert_ne!(code, 0, "an unknown section is refused: {out}");
    let (code, out) = oxy(
        &a,
        &file,
        &[
            "proxy",
            "defaults",
            "save",
            "--section",
            "listeners",
            "--section",
            "logging",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out["data"]["sections"],
        serde_json::json!(["listeners", "logging"]),
        "{out}"
    );
    assert!(file.exists());
    let (code, out) = oxy(&a, &file, &["proxy", "defaults", "show"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out["data"]["content"]["logging"]["record_refused"], false,
        "{out}"
    );

    // The next project starts with them.
    let b = dir.path().join("b");
    let (code, out) = oxy(&b, &file, &["init"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out["data"]["defaults"]["applied"],
        serde_json::json!(["listeners", "logging"]),
        "{out}"
    );
    let _stop_b = Stop(&b, &file);
    let (code, out) = oxy(&b, &file, &["proxy", "listeners", "list"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["listeners"][0]["name"], "main", "{out}");
    assert_eq!(out["data"]["listeners"][0]["ca_page"], false, "{out}");
    let (code, out) = oxy(&b, &file, &["proxy", "logging", "show"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["settings"]["record_refused"], false, "{out}");

    // --no-defaults: a plain project.
    let c = dir.path().join("c");
    let (code, out) = oxy(&c, &file, &["init", "--no-defaults"]);
    assert_eq!(code, 0, "{out}");
    assert!(out["data"]["defaults"].is_null(), "{out}");

    let (code, out) = oxy(&b, &file, &["proxy", "defaults", "clear"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["exists"], false, "{out}");
    assert!(!file.exists());
}
