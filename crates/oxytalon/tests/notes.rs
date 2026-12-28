//! `oxytalon notes` and Replay collections against a live daemon.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use serde_json::Value;

fn oxy(project: &Path, args: &[&str]) -> (i32, String) {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out_path = project.join(format!("out-{}-{n}.txt", std::process::id()));
    let status = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdout(std::fs::File::create(&out_path).unwrap())
        .status()
        .expect("run oxytalon");
    let text = std::fs::read_to_string(&out_path).unwrap();
    (status.code().unwrap_or(-1), text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notes_and_collections_from_the_cli() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::System,
        "test",
    )
    .unwrap();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // What a person has open in the desktop app shows in the terminal.
    let ana = oxytalon_model::Origin::User("ana".into());
    engine.set_open(&ana, "w", vec!["note:1".into()]).unwrap();
    let (code, out) = oxy(&p, &["who"]);
    assert_eq!(code, 0, "{out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(out.contains("\"ana\"") && out.contains("note:1"), "{v}");
    tokio::task::spawn_blocking(move || steps(&p))
        .await
        .unwrap();
}

fn steps(p: &Path) {
    let ok = |args: &[&str]| -> Value {
        let (code, text) = oxy(p, args);
        assert_eq!(code, 0, "{args:?}: {text}");
        let v: Value = serde_json::from_str(text.trim()).expect("JSON");
        v["data"].clone()
    };
    let fails = |args: &[&str]| assert_ne!(oxy(p, args).0, 0, "{args:?}");

    let raw = p.join("req.txt");
    std::fs::write(&raw, "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
    let raw = raw.to_str().unwrap();
    for name in ["one", "two"] {
        let s = ok(&[
            "replay",
            "new",
            "--target",
            "https://a.test",
            "--raw",
            raw,
            "--name",
            name,
            "--collection",
            "Auth",
        ]);
        assert_eq!(s["collection"], "Auth", "{s}");
    }
    assert_eq!(
        ok(&["replay", "move", "--from", "Auth", "--to", "Login"])["moved"],
        2
    );
    assert_eq!(ok(&["replay", "move", "two", "--to", ""])["moved"], 1);
    fails(&["replay", "move", "nope", "--to", "X"]);
    let s = ok(&["replay", "edit", "one", "--note", "403 as bob"]);
    assert_eq!(
        (&s["collection"], &s["note"]),
        (&"Login".into(), &"403 as bob".into())
    );

    let n = ok(&[
        "notes",
        "add",
        "Roles",
        "--folder",
        "acme",
        "--text",
        "bob is a user",
        "--on",
        "replay:1",
    ]);
    assert_eq!(n["body"], "bob is a user\n\n[[replay:1]]", "{n}");
    let id = n["id"].to_string();
    ok(&["notes", "append", &id, "--text", "alice is admin"]);
    fails(&["notes", "append", &id]);
    fails(&["notes", "edit", &id, "--text", "x", "--revision", "1"]);

    // Out to a file, changed, and back.
    let (_, text) = oxy(p, &["notes", "show", &id, "--raw"]);
    assert_eq!(text, "bob is a user\n\n[[replay:1]]\nalice is admin\n");
    let file = p.join("note.md");
    std::fs::write(&file, text.replace("bob", "carol")).unwrap();
    ok(&["notes", "edit", &id, "--file", file.to_str().unwrap()]);
    let n = ok(&["notes", "show", &id]);
    assert_eq!(n["refs"][0]["title"], "one", "{n}");
    assert!(n["body"].as_str().unwrap().starts_with("carol"), "{n}");

    let count = |args: &[&str]| ok(args)["notes"].as_array().unwrap().len();
    assert_eq!(count(&["notes", "list", "--on", "replay:1"]), 1);
    assert_eq!(count(&["notes", "list", "--on", "replay:2"]), 0);
    assert_eq!(count(&["notes", "list", "--find", "ALICE"]), 1);
    assert_eq!(count(&["notes", "list", "--folder", "other"]), 0);
    fails(&["notes", "list", "--on", "job:1"]);

    let login = ok(&["notes", "add", "Login", "--text", "password: hunter2"]);
    let (_, md) = oxy(p, &["notes", "export", "--out", "-"]);
    assert!(
        !md.contains("hunter2") && md.contains("[redacted, 7"),
        "{md}"
    );
    let all = ["notes", "export", "--out", "-", "--include-credentials"];
    assert!(oxy(p, &all).1.contains("password: hunter2"));
    ok(&["notes", "rm", &login["id"].to_string()]);
    assert!(
        md.contains("## Roles") && md.contains("(replay #1: one)"),
        "{md}"
    );

    // A picture in, out by itself and with an export.
    let png = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../desktop/assets/icon-256.png"
    );
    fails(&["notes", "append", &id, "--picture", file.to_str().unwrap()]);
    let n = ok(&[
        "notes",
        "append",
        &id,
        "--text",
        "looks like",
        "--picture",
        png,
    ]);
    assert!(
        n["body"]
            .as_str()
            .unwrap()
            .ends_with("looks like\n\n[[picture:1]]\n"),
        "{n}"
    );
    let same = |path: &str| assert_eq!(std::fs::read(path).unwrap(), std::fs::read(png).unwrap());
    let copy = p.join("copy.png");
    let copy = copy.to_str().unwrap();
    let r = ok(&["notes", "picture", "1", "--out", copy]);
    assert_eq!(
        (&r["width"], &r["height"]),
        (&256.into(), &256.into()),
        "{r}"
    );
    same(copy);
    let md = p.join("all notes.md");
    let r = ok(&["notes", "export", "--out", md.to_str().unwrap()]);
    assert_eq!(r["pictures"], 1, "{r}");
    let text = std::fs::read_to_string(&md).unwrap();
    assert!(
        text.contains("![picture](<all notes-pictures/picture-1.png>)"),
        "{text}"
    );
    same(p.join("all notes-pictures/picture-1.png").to_str().unwrap());

    ok(&["notes", "rm", &id]);
    fails(&["notes", "show", &id]);
    fails(&["notes", "picture", "1", "--out", copy]);
}
