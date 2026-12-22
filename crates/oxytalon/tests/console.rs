//! `oxytalon console` against a live daemon: consoles are off until switched
//! on, then a command runs and streams its output and the console is listed.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;

fn oxy(project: &Path, args: &[&str]) -> (i32, serde_json::Value) {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out_path = project.join(format!("out-{}-{n}.txt", std::process::id()));
    let stdout = std::fs::File::create(&out_path).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_oxytalon"))
        .arg("--project")
        .arg(project)
        .arg("--no-start")
        .args(args)
        .env("OXYTALON_LOG", "warn")
        .stdout(stdout)
        .status()
        .expect("run oxytalon");
    let text = std::fs::read_to_string(&out_path).unwrap();
    let json = serde_json::from_str(text.lines().last().unwrap_or("null"))
        .unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {text}"));
    (status.code().unwrap_or(-1), json)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_from_the_cli() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    let p = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::Defaults,
    )
    .unwrap();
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
    let run = |args: Vec<String>| {
        let p = p.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                oxy(&p, &args)
            })
            .await
            .unwrap()
        }
    };
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    // Off by default; running a command is refused.
    let (code, out) = run(v(&["console", "allow", "show"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["shell_enabled"], false, "{out}");
    let (code, _) = run(v(&["console", "run", "echo", "hi"])).await;
    assert_ne!(code, 0, "a command is refused while consoles are off");

    // Switch them on, run a command, see its output and the console listed.
    let (code, out) = run(v(&["console", "allow", "on"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["shell_enabled"], true, "{out}");

    let (code, out) = run(v(&["console", "run", "echo", "console-hi"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["command"], "echo console-hi", "{out}");
    assert_eq!(out["data"]["state"], "exited", "{out}");

    let (code, out) = run(v(&["console", "list"])).await;
    assert_eq!(code, 0, "{out}");
    let consoles = out["data"]["consoles"].as_array().unwrap();
    assert!(
        consoles.iter().any(|c| c["command"] == "echo console-hi"),
        "{out}"
    );

    // Switch off again.
    let (code, out) = run(v(&["console", "allow", "off"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["shell_enabled"], false, "{out}");
}
