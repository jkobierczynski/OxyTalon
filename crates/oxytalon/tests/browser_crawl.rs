//! `oxytalon crawl browser` and `crawl do-not-click` against a live daemon:
//! the browser crawler reached through the proto/CLI path. Previews a crawl
//! (no browser started, nothing sent) and edits the do-not-click list.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use oxytalon_core::{Engine, SystemScopeSource};
use oxytalon_model::scope::SystemScope;
use oxytalon_model::{Origin, Scope};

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
async fn the_browser_crawler_surface_from_the_cli() {
    let dir = if cfg!(unix) {
        tempfile::Builder::new().prefix("oxy").tempdir_in("/tmp")
    } else {
        tempfile::Builder::new().prefix("oxy").tempdir()
    }
    .unwrap();
    // The browser crawler is off by default; enable every module.
    let p = oxytalon_core::create_project_with(
        &dir.path().join("p"),
        &oxytalon_core::modules::ModuleChoice::All,
    )
    .unwrap();
    let engine = Engine::open(
        &p,
        SystemScopeSource::Fixed(SystemScope::Absent),
        oxytalon_net::Resolver::System,
        "test",
    )
    .unwrap();
    let me = Origin::User("t".into());
    let scope: Scope = serde_json::from_str(r#"{"allow":[{"cidr":"127.0.0.1/32"}]}"#).unwrap();
    engine
        .new_engagement(&me, "browser crawl e2e", scope)
        .unwrap();
    let _server = tokio::spawn(oxytalon_api::serve_engine(engine.clone()));
    for _ in 0..100 {
        if oxytalon_api::connect(&p).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let p2 = p.clone();
    let run = move |args: Vec<String>| {
        let p = p2.clone();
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

    // A preview checks the spec and names the browser; nothing starts.
    let (code, out) = run(v(&[
        "crawl",
        "browser",
        "http://127.0.0.1:9/app/",
        "--max-states",
        "20",
        "--max-requests",
        "150",
        "--form-value",
        "Email=a@example.test",
        "--dry-run",
    ]))
    .await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(out["data"]["kind"], "browser_crawl", "{out}");
    assert_eq!(out["data"]["state"], "preview", "{out}");
    assert_eq!(out["data"]["id"], 0, "{out}");
    // A seed that is not http(s) is refused.
    let (code, out) = run(v(&["crawl", "browser", "ftp://127.0.0.1/", "--dry-run"])).await;
    assert_ne!(code, 0, "{out}");

    // The do-not-click list: defaults, a change, then back to the defaults.
    let (code, out) = run(v(&["crawl", "do-not-click", "show"])).await;
    assert_eq!(code, 0, "{out}");
    // The stored list is normalized (sorted); compare as sets.
    let sorted = |v: &serde_json::Value| {
        let mut w: Vec<String> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap().to_string())
            .collect();
        w.sort();
        w
    };
    let defaults = sorted(&out["data"]["default_do_not_click"]);
    assert!(defaults.iter().any(|w| w == "logout"), "{out}");
    assert_eq!(sorted(&out["data"]["do_not_click"]), defaults, "{out}");
    let (code, out) = run(v(&["crawl", "do-not-click", "add", "Archive"])).await;
    assert_eq!(code, 0, "{out}");
    let words = out["data"]["do_not_click"].as_array().unwrap().clone();
    assert!(words.iter().any(|w| w == "archive"), "{out}");
    assert!(words.iter().any(|w| w == "logout"), "{out}");
    let (code, out) = run(v(&["crawl", "do-not-click", "rm", "logout"])).await;
    assert_eq!(code, 0, "{out}");
    assert!(
        !out["data"]["do_not_click"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "logout"),
        "{out}"
    );
    let (code, out) = run(v(&["crawl", "do-not-click", "reset"])).await;
    assert_eq!(code, 0, "{out}");
    assert_eq!(sorted(&out["data"]["do_not_click"]), defaults, "{out}");

    oxytalon_api::connect(&p)
        .await
        .unwrap()
        .shutdown(oxytalon_api::pb::ShutdownRequest {})
        .await
        .ok();
}
