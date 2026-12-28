//! `oxytalon secrets` against a live daemon: listed by name, forgotten, and
//! no value in anything it prints.

use std::path::Path;
use std::process::Command;

use oxytalon_core::session::SessionChange;
use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::Origin;
use oxytalon_model::scope::SystemScope;

const TOKEN: &str = "planted-session-token";

fn oxy(project: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .output()
        .expect("run oxytalon");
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
