//! `oxytalon secrets` against a live daemon: listed by name, forgotten, and
//! no value in anything it prints.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use oxytalon_core::session::SessionChange;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::Origin;
use oxytalon_model::scope::SystemScope;

const TOKEN: &str = "planted-session-token";

fn oxy(project: &Path, args: &[&str]) -> (i32, String) {
    typing(project, "", args)
}

/// With this on standard input.
fn typing(project: &Path, input: &str, args: &[&str]) -> (i32, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run oxytalon");
    // One that asks for nothing may be gone before it is read.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let out = child.wait_with_output().unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(!text.contains(TOKEN), "{args:?} shows the value: {text}");
    (out.status.code().unwrap_or(-1), text)
}

#[tokio::test(flavor = "multi_thread")]
async fn secrets_from_the_cli() {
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
    let key_file = dir.path().join("secret.key");
    engine.use_key_file(&key_file).unwrap();
    let me = Origin::User("tester".into());
    let set = SessionChange::SetSecret {
        name: "token".into(),
        value: Some(TOKEN.into()),
    };
    for change in [SessionChange::Create, set] {
        engine.change_session(&me, "alice", change).unwrap();
    }
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine));
    for _ in 0..200 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    tokio::task::spawn_blocking(move || {
        let id = "session-profile/1/token";
        let (code, list) = oxy(&p, &["secrets", "list"]);
        assert!(
            code == 0 && list.contains(id) && list.contains("alice"),
            "{list}"
        );
        let (code, none) = oxy(&p, &["secrets", "list", "--kind", "oast"]);
        assert!(code == 0 && !none.contains(id), "{none}");
        let (code, bad) = oxy(&p, &["secrets", "list", "--kind", "x"]);
        assert!(code != 0 && bad.contains("session-profile"), "{bad}");

        // Where the key is; a place that is none changes nothing.
        let file = key_file.display().to_string();
        for args in [&["secrets", "key"][..], &["secrets", "unlock"], &["status"]] {
            let (code, key) = oxy(&p, args);
            let key = key.replace("\\\\", "\\");
            assert!(code == 0 && key.contains(&file), "{args:?}: {key}");
        }
        std::fs::remove_file(&key_file).unwrap();
        let (_, gone) = oxy(&p, &["secrets", "key"]);
        assert!(gone.contains("is gone"), "{gone}");
        let (code, r) = oxy(&p, &["secrets", "key", "key-file"]);
        assert!(
            code == 0 && !r.contains("is gone") && key_file.exists(),
            "{r}"
        );
        assert_ne!(oxy(&p, &["secrets", "key", "pocket"]).0, 0);

        let (code, r) = oxy(&p, &["secrets", "rotate-key"]);
        assert!(code == 0 && r.contains("\"secrets\":2"), "{r}");
        // Under a passphrase, which comes from standard input only.
        let pass = "correct horse battery staple";
        let under = ["secrets", "key", "passphrase"];
        let (code, r) = oxy(&p, &under);
        assert!(code != 0 && r.contains("--passphrase-stdin"), "{r}");
        assert_ne!(oxy(&p, &[&under[..], &[pass]].concat()).0, 0);
        let under = [&["--passphrase-stdin"], &under[..]].concat();
        let (code, r) = typing(&p, "short\n", &under);
        assert!(code != 0 && r.contains("12"), "{r}");
        let (code, r) = typing(&p, &format!("{pass}\n"), &under);
        assert!(
            code == 0 && r.contains("\"holder\":\"passphrase\"") && !r.contains(pass),
            "{r}"
        );

        // All of them only when it is said twice.
        let (code, r) = oxy(&p, &["secrets", "forget", "--all"]);
        assert!(code != 0 && r.contains("--yes"), "{r}");
        assert_ne!(oxy(&p, &["secrets", "forget"]).0, 0);
        let (code, r) = oxy(&p, &["secrets", "forget", "--all", "--dry-run"]);
        assert!(code == 0 && r.contains(id), "{r}");
        assert!(oxy(&p, &["secrets", "list"]).1.contains(id));

        let (code, r) = oxy(&p, &["secrets", "forget", id]);
        assert!(code == 0 && r.contains(id), "{r}");
        assert!(!oxy(&p, &["secrets", "list"]).1.contains(id));
        assert_ne!(oxy(&p, &["secrets", "forget", id]).0, 0, "gone already");
    })
    .await
    .unwrap();
}

/// A new daemon has to be given the passphrase, and says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_passphrase_is_asked_for_after_a_start() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project(&dir.path().join("p")).unwrap();
    let open = || {
        let e = Engine::open(
            &p,
            SystemScopeSource::Fixed(SystemScope::Absent),
            oxytalon_net::Resolver::System,
            "test",
        )
        .unwrap();
        e.use_key_file(&dir.path().join("secret.key")).unwrap();
        e
    };
    let pass = "correct horse battery staple";
    let me = Origin::User("tester".into());
    let engine = open();
    let set = SessionChange::SetSecret {
        name: "token".into(),
        value: Some(TOKEN.into()),
    };
    for change in [SessionChange::Create, set] {
        engine.change_session(&me, "alice", change).unwrap();
    }
    let under = oxytalon_core::keys::MoveKeyReq {
        holder: "passphrase".into(),
        passphrase: Some(pass.into()),
    };
    engine.move_secret_key(&me, &under).unwrap();
    let last = Arc::downgrade(&engine);
    drop(engine);
    // A worker may hold it for a moment longer.
    while last.upgrade().is_some() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    tokio::spawn(oxytalon_api::serve_engine(open()));
    for _ in 0..200 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::task::spawn_blocking(move || {
        let (_, r) = oxy(&p, &["status"]);
        assert!(r.contains("\"needs_passphrase\":true"), "{r}");
        let unlock = ["--passphrase-stdin", "secrets", "unlock"];
        let (code, r) = typing(&p, "not the passphrase\n", &unlock);
        assert!(code != 0 && r.contains("permission_denied"), "{r}");
        let (code, r) = typing(&p, &format!("{pass}\n"), &unlock);
        assert!(code == 0 && r.contains("\"state\":\"open\""), "{r}");
    })
    .await
    .unwrap();
}
